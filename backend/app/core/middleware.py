# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Middleware Module
===============================

FastAPI middleware for:
- Rate limiting
- Request logging
- Error handling
- Request ID tracking
"""

import asyncio
import functools
import inspect
import logging
import re
import time
import uuid
from collections.abc import Awaitable, Callable, Iterator, Sequence
from typing import Any

from fastapi import FastAPI, Request, Response, status
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from app.core.audit_context import AuditContextMiddleware
from app.core.known_caller import BEFORE_SIGN_IN, FIRST_PART_WITHIN_SECONDS, is_known
from app.core.logging import request_id_var
from app.core.url_secrets import reply_text

logger = logging.getLogger(__name__)

# Allowed characters for client-supplied X-Request-ID. Anything else is
# ignored and the server generates a fresh UUID instead.
_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9\-_]{1,128}$")


# ===========================================
# CSRF Protection Middleware
# ===========================================


class CSRFMiddleware(BaseHTTPMiddleware):
    """
    Double-submit cookie CSRF protection.

    For state-changing methods (POST, PUT, PATCH, DELETE), requires the
    ``X-CSRF-Token`` header to match the ``freesdn_csrf`` cookie value.

    Exempt paths (literal, set-lookup — NOT prefix matching):
      - Auth login/register/token endpoints (no session yet)
      - OAuth2 token endpoint (form-based, CORS-protected)
      - Public SSO flow endpoints (OIDC/SAML/LDAP authentication)
      - Password reset request/confirm
      - Setup wizard endpoints
      - Health checks
      - WebSocket upgrade (uses its own auth)

    Administrative endpoints (SSO providers CRUD, test-connection, etc.)
    are NOT exempt and must carry a CSRF token.
    """

    # These paths and what is below them are always exempt. Kept narrow:
    # everything else must be an exact match in _CSRF_EXEMPT_PATHS.
    _EXEMPT_PREFIX_WHITELIST = (
        "/health",
        "/api/v1/health",
        "/api/v1/ws",  # WebSocket upgrade paths — have their own auth
    )

    # The exact set of paths that are CSRF-exempt because they're part of
    # the public authentication flow and cannot reasonably carry a CSRF
    # token. Administrative endpoints (providers CRUD, test-connection)
    # are NOT exempt.
    _CSRF_EXEMPT_PATHS: frozenset[str] = frozenset(
        {
            # Setup wizard — runs before any session exists
            #
            # Every POST here is gated by require_setup_incomplete, which 403s
            # the instant a super_admin exists, so exempting them is bounded by
            # that gate rather than by CSRF.
            #
            # /restore and /database/migrate were missing, and both are on the
            # disaster-recovery path. On a fresh install the operator clicks
            # "Restore from a backup instead", picks their .fsdnvault, enters
            # the passphrase -- and gets 403 "CSRF token missing" before
            # restore_from_vault is ever entered. There is no session cookie yet,
            # so no browser could ever have satisfied it. That is the single
            # worst moment to hand someone an error: they have already lost the
            # instance and this file is the only copy.
            #
            # /admin sits beside them with the identical gate and was exempt,
            # which is what made the omission invisible: the wizard's happy path
            # worked perfectly.
            "/api/v1/setup/status",
            "/api/v1/setup/admin",
            "/api/v1/setup/restore",
            "/api/v1/setup/database/migrate",
            "/api/v1/setup/organization",
            "/api/v1/setup/controllers",
            "/api/v1/setup/modules",
            "/api/v1/setup/complete",
            # SSO flow — literal paths only, NOT a prefix
            "/api/v1/auth/sso/providers/public",  # list providers, GET only
            "/api/v1/auth/sso/oidc/authorize",
            "/api/v1/auth/sso/oidc/callback",
            "/api/v1/auth/sso/saml/login",
            "/api/v1/auth/sso/saml/callback",
            "/api/v1/auth/sso/ldap/authenticate",
            # Password reset flow
            # NOTE: the actual routes registered
            # in endpoints/auth.py use ``-`` not ``/`` for the action segment
            # (``reset-request`` / ``reset``, NOT ``reset/request`` /
            # ``reset/confirm``). With the old values, every legitimate
            # password-reset POST was rejected with 403 "CSRF token missing"
            # because the no-cookie pre-auth client could not present one.
            "/api/v1/auth/password/reset-request",
            "/api/v1/auth/password/reset",
            # Standard login (no cookie yet so no CSRF token to present)
            "/api/v1/auth/login",
            "/api/v1/auth/register",
            "/api/v1/auth/token",
            "/api/v1/auth/refresh",
            "/api/v1/auth/login/mfa",
        }
    )

    # The calls of an edge agent, each with its method. They take the agent's own key, in
    # the X-Agent-Key header or in the body of a verify, and never look at a cookie: all of
    # them were refused (E1680). DELETE on a task is a person's.
    _AGENT_KEY_ROUTES = (
        ("POST", re.compile(r"/api/v1/agents/auth/verify")),
        ("POST", re.compile(r"/api/v1/agents/[^/]+/heartbeat")),
        ("PATCH", re.compile(r"/api/v1/agents/tasks/[^/]+")),
        ("POST", re.compile(r"/api/v1/agents/site/[^/]+/report-subnets")),
    )

    _SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

    # CSRF-exempt endpoints that nonetheless SET session cookies. They have no
    # pre-session CSRF token to present, so a cross-site auto-submitting form
    # (esp. the form-urlencoded /auth/token) could silently log a victim into an
    # ATTACKER-controlled account (login CSRF / session fixation). We gate these
    # on a same-origin / CORS-allowlisted Origin instead.
    _LOGIN_COOKIE_PATHS = frozenset(
        {
            "/api/v1/auth/login",
            "/api/v1/auth/token",
            "/api/v1/auth/login/mfa",
            "/api/v1/auth/refresh",
        }
    )

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # Skip safe (read-only) methods
        if request.method in self._SAFE_METHODS:
            return await call_next(request)

        # Skip exempt paths — literal set lookup (NOT prefix match) so that
        # admin endpoints nested under /api/v1/auth/sso/* (providers CRUD,
        # test-connection, etc.) still require CSRF.
        path = request.url.path
        if path in self._CSRF_EXEMPT_PATHS:
            # Login-CSRF guard: cookie-setting login endpoints reject a
            # cross-origin browser POST. Non-browser clients (no Origin/Referer)
            # are unaffected — they are not a browser-CSRF vector.
            if path in self._LOGIN_COOKIE_PATHS and not self._origin_allowed(request):
                return JSONResponse(
                    status_code=status.HTTP_403_FORBIDDEN,
                    content={"error": {"code": 403, "message": "cross-origin login blocked"}},
                )
            return await call_next(request)
        # A tiny whitelist of legitimate prefix matches (health, WS upgrade).
        if any(path == p or path.startswith(f"{p}/") for p in self._EXEMPT_PREFIX_WHITELIST):
            return await call_next(request)

        # Skip CSRF only if X-API-Key is present AND no session cookie is
        # present. SECURITY: If both an API key header and a cookie are
        # present, an attacker with XSS could send fake X-API-Key: junk
        # with credentials:'include' to bypass CSRF while still riding on
        # the victim's cookie session. Require the cookie to be absent.
        from app.core.cookies import ACCESS_COOKIE

        has_cookie = ACCESS_COOKIE in request.cookies
        if request.headers.get("X-API-Key") and not has_cookie:
            return await call_next(request)

        # Skip CSRF only if using Bearer token AND no cookie auth present.
        # SECURITY: If both Bearer header and cookie exist, enforce CSRF —
        # an attacker could send "Authorization: Bearer garbage" to bypass
        # CSRF while the cookie fallback authenticates with the victim's session.
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer ") and not has_cookie:
            return await call_next(request)

        # An agent has no session: with one, these are checked like every other route.
        if not has_cookie and any(
            request.method == method and route.fullmatch(path)
            for method, route in self._AGENT_KEY_ROUTES
        ):
            return await call_next(request)

        # Nor has the sender of a plugin's signed call, which shows its signature and nothing
        # else: it was refused here, before anybody looked at that (E1940).
        if not has_cookie:
            from app.plugins.loader import plugin_loader

            if plugin_loader.plugin_with_public_route(path, request.method):
                return await call_next(request)

        # For cookie-based auth: enforce CSRF
        csrf_cookie = request.cookies.get("freesdn_csrf")
        csrf_header = request.headers.get("X-CSRF-Token")

        if not csrf_cookie or not csrf_header:
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"error": {"code": 403, "message": "CSRF token missing"}},
            )

        if not _constant_time_compare(csrf_cookie, csrf_header):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"error": {"code": 403, "message": "CSRF token mismatch"}},
            )

        return await call_next(request)

    @staticmethod
    def _origin_allowed(request: Request) -> bool:
        """True if a login POST's browser Origin is same-origin or CORS-listed.

        Returns True when there is no Origin/Referer at all (curl / mobile /
        server-to-server clients are not a browser-CSRF vector). When a browser
        does send an Origin (or we can derive one from Referer), it must match
        the request's own origin or an entry in ``settings.CORS_ORIGINS`` — the
        same allowlist the SPA is served from. A cross-site attacker form posts
        its own Origin, which matches neither, and is rejected.
        """
        from urllib.parse import urlparse

        from app.core.config import settings

        origin = request.headers.get("origin")
        if not origin:
            referer = request.headers.get("referer")
            if not referer:
                return True  # no browser-supplied origin → not a CSRF vector
            parsed_ref = urlparse(referer)
            if not parsed_ref.scheme or not parsed_ref.netloc:
                return True
            origin = f"{parsed_ref.scheme}://{parsed_ref.netloc}"

        if origin in set(settings.CORS_ORIGINS or []):
            return True

        # Same-origin fallback: compare against the request's public origin,
        # honouring the reverse-proxy forwarded headers the app runs behind.
        fwd_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip()
        host = request.headers.get("x-forwarded-host") or request.headers.get("host")
        scheme = fwd_proto or request.url.scheme
        if host:
            return origin == f"{scheme}://{host}"
        return False


def _constant_time_compare(a: str, b: str) -> bool:
    """Constant-time string comparison to prevent timing attacks."""
    import hmac

    return hmac.compare_digest(a.encode(), b.encode())


# ===========================================
# Request ID Middleware
# ===========================================


def apply_request_response_headers(request: Request, response: Response, request_id: str) -> None:
    """Apply the existing correlation/security policy to ordinary and outer errors."""
    response.headers["X-Request-ID"] = request_id

    # ── Security Headers ──────────────────────────────────────────
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    # Content-Security-Policy — restrict resource loading.
    # connect-src is 'self' ONLY: same-origin WebSocket (wss://same-host)
    # is already covered by 'self', so we do not need the ws:/wss:
    # wildcards. Removing them prevents data exfiltration to
    # attacker-controlled WebSocket endpoints in the event of an XSS.
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "font-src 'self'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'self'; "
        "form-action 'self'"
    )
    # HSTS — when requests come over HTTPS (or via reverse proxy)
    proto = request.headers.get("X-Forwarded-Proto", request.url.scheme)
    if proto == "https":
        response.headers["Strict-Transport-Security"] = (
            "max-age=63072000; includeSubDomains; preload"
        )


class RequestIDMiddleware(BaseHTTPMiddleware):
    """
    Adds a unique request ID to each request for tracing.

    The ID is read from ``X-Request-ID`` (preserving upstream IDs from
    reverse proxies) or generated. It is stored in:
      - ``request.state.request_id`` for handlers to access synchronously
      - the ``request_id_var`` ContextVar so log records emitted anywhere
        inside the request lifecycle automatically include it in JSON output

    The ID is echoed back as ``X-Request-ID`` for client-side correlation.
    Also injects standard security response headers.
    """

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # Distinguish client-supplied IDs from server-generated ones so
        # that log poisoning / forged correlation IDs are visible as
        # ``ext-`` in logs. Only accept a tightly-validated format.
        client_supplied = request.headers.get("X-Request-ID", "").strip()
        if client_supplied and _REQUEST_ID_PATTERN.match(client_supplied):
            request_id = f"ext-{client_supplied[:120]}"
        else:
            request_id = str(uuid.uuid4())

        # Store in request state for access in handlers
        request.state.request_id = request_id

        # Set ContextVar so structured logs inside this request include it.
        token = request_id_var.set(request_id)
        # The request is one operation: the controllers it loads, as it loaded them,
        # are what its staged writes are checked against (US-2,
        # ``app/core/controller_reach.py``).
        from app.core.controller_reach import begin_operation, live_action_scope, operation_var

        operation = begin_operation(arrived=asyncio.get_running_loop().time())
        try:
            # A live device action's hold on the read-only switch lasts the request (RO-2).
            async with live_action_scope():
                response = await call_next(request)
        finally:
            operation_var.reset(operation)
            request_id_var.reset(token)

        apply_request_response_headers(request, response, request_id)

        return response


# ===========================================
# Request Logging Middleware
# ===========================================


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """
    Logs all HTTP requests with timing information.
    """

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        start_time = time.time()

        # Get request info
        request_id = getattr(request.state, "request_id", "unknown")
        method = request.method
        path = request.url.path
        client_ip = request.client.host if request.client else "unknown"

        # Log request start
        logger.info(
            "Request started",
            extra={
                "request_id": request_id,
                "method": method,
                "path": path,
                "client_ip": client_ip,
            },
        )

        # Process request
        response = await call_next(request)

        # Calculate duration
        duration_ms = (time.time() - start_time) * 1000

        # Log request completion
        log_method = logger.info if response.status_code < 400 else logger.warning
        log_method(
            "Request completed",
            extra={
                "request_id": request_id,
                "method": method,
                "path": path,
                "status_code": response.status_code,
                "duration_ms": round(duration_ms, 2),
                "client_ip": client_ip,
            },
        )

        # Add timing header
        response.headers["X-Response-Time"] = f"{duration_ms:.2f}ms"

        return response


# ===========================================
# Rate Limiting Middleware
# ===========================================


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Redis-backed sliding-window rate limiter.

    Uses a sorted set per client key with timestamps as scores.

    Fail-mode policy:
      - For ``/api/v1/auth/*`` routes: fail CLOSED with 503 when Redis
        is unreachable. Otherwise an attacker who can DoS Redis would
        defeat the credential-stuffing protections (per-IP burst and
        per-username windows) and the endpoint-level
        ``check_auth_rate_limit()`` simultaneously.
      - For every other route: fail OPEN (allow the request) to prevent
        a Redis blip from taking the whole product down. The normal
        global request rate is much higher than the auth limits, so the
        DoS risk of skipping a few rate-limit decisions is acceptable.

    ``enabled=False`` (RATE_LIMIT_ENABLED) lifts it for every route but the
    authentication ones, whose limits cannot be turned off: those under ``/auth/``
    and the others that take a password, a code or a key from somebody not signed in.
    """

    # Path prefix whose requests must be rejected on Redis failure.
    _FAIL_CLOSED_PREFIX = "/api/v1/auth/"
    # Beside ``auth/``: OAuth2 clients and codes, an agent's key, the setup code.
    _CREDENTIAL_ROUTES = ("oauth2/", "agents/auth/", "setup/")
    # Callers remembered as logged; one more and all are forgotten.
    _MOST_TOLD = 10_000

    def __init__(
        self,
        app: ASGIApp,
        requests_per_minute: int = 60,
        burst_limit: int = 10,
        auth_path_prefix: str | None = None,
        enabled: bool = True,
    ):
        super().__init__(app)
        self.enabled = enabled
        self.requests_per_minute = requests_per_minute
        self.burst_limit = burst_limit
        # Capture the actual application's auth namespace. Request headers and
        # subsequent settings changes cannot redirect this fail-closed policy.
        prefix = self._FAIL_CLOSED_PREFIX if auth_path_prefix is None else auth_path_prefix
        if (
            type(prefix) is not str
            or not prefix.startswith("/")
            or not prefix.endswith("/auth/")
            or any(c in prefix for c in ("?", "#", "\\", "%"))
            or any(ord(c) <= 32 or ord(c) == 127 for c in prefix)
        ):
            raise ValueError("Explicit canonical authentication path prefix required")
        self.auth_path_prefix = prefix
        root = prefix.removesuffix("auth/")
        self._always_limited = (prefix, *(root + route for route in self._CREDENTIAL_ROUTES))
        self._redis: Any = None
        self._redis_loop: Any = None
        self._told: dict[str, float] = {}

    def _tell(self, client_key: str, path: str, limit: str, now: float) -> None:
        """Log that this caller is being slowed down, once a minute for each: the request
        log is behind this middleware, so nothing said it (E1221), and a line for every
        refused request would fill the log."""
        if now - self._told.get(client_key, float("-inf")) < 60:
            return
        if len(self._told) >= self._MOST_TOLD:
            self._told.clear()
        self._told[client_key] = now
        logger.warning("Request limit (%s) reached by %s on %s", limit, client_key, path)

    def _get_redis(self) -> Any:
        """Lazy-init async Redis client, re-created if the running event loop
        changed since it was built.

        A ``redis.asyncio`` client is bound to the event loop it was created on.
        In production there is ONE loop for the app's lifetime, so this caches once
        and never re-creates. Under pytest-asyncio (a fresh loop per test) the
        cached client would otherwise be bound to a closed loop and every command
        would raise — which the rate limiter catches as 'Redis unavailable' and
        fail-closes (503) on /auth/*. Keying the cache on the loop self-heals that
        without changing prod behavior."""
        import asyncio

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if self._redis is None or self._redis_loop is not loop:
            from app.core.redis_client import get_async_redis

            self._redis = get_async_redis(
                decode_responses=True,
                socket_connect_timeout=2,
                socket_timeout=2,
            )
            self._redis_loop = loop
        return self._redis

    def _get_client_key(self, request: Request) -> str:
        """Return the rate-limit bucket key for this request.

        Prefer a per-USER bucket so that many users behind one NAT/CGNAT
        egress IP (e.g. a corporate office or VPN concentrator) don't all
        share — and exhaust — a single per-IP budget, and so a busy SPA
        gets its own envelope. We derive the user from the ``freesdn_access``
        cookie's JWT ``sub`` claim.

        SECURITY: pre-auth, we MUST NOT trust any *unverified*
        user-supplied header/cookie as a bucket key — an attacker could
        otherwise rotate the value on every request and get a fresh bucket
        each time, effectively bypassing the limit. We therefore only honour
        the cookie when its signature/issuer/audience VERIFY against our
        SECRET_KEY (cheap, local, no network/Redis roundtrip). A forged or
        rotated token fails verification and falls straight through to the
        per-IP bucket. We deliberately skip the blacklist/token_version
        checks here (those are a heavier, post-auth concern handled at the
        endpoint layer) — a revoked-but-still-unexpired token only affects
        which rate bucket the caller lands in, never authorization.
        """
        sub = self._verified_subject(request)
        if sub:
            return f"rl:user:{sub}"
        client_ip = request.client.host if request.client else "unknown"
        return f"rl:ip:{client_ip}"

    @staticmethod
    def _verified_subject(request: Request) -> str | None:
        """Return the signature-verified JWT ``sub`` from the access cookie.

        Returns ``None`` if there is no cookie or it fails verification.
        Verification is a local HMAC check (no DB/Redis), so this is cheap
        enough to run on every request.
        """
        from app.core.cookies import ACCESS_COOKIE

        token = request.cookies.get(ACCESS_COOKIE)
        if not token:
            return None
        from app.core.security import read_token

        payload = read_token(token)
        if payload is None or payload.get("type") != "access":
            return None
        sub = payload.get("sub")
        return str(sub) if sub else None

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # Skip rate limiting for health checks (/, /live, /ready, /db, etc.).
        # Probe traffic from k8s readiness probes and L4/L7 load balancers
        # hits these every few seconds — being rate-limited would mark the
        # backend unhealthy under load. Prefix match (was exact match — bug).
        path = request.url.path
        if (
            path == "/health"
            or path.startswith("/health/")
            or path == "/api/v1/health"
            or path.startswith("/api/v1/health/")
        ):
            return await call_next(request)
        # Stream tokens are lightweight JWT minting (already behind auth)
        if re.match(r"^/api/v1/cameras/[0-9a-fA-F\-]+/stream-token$", request.url.path):
            return await call_next(request)
        if not self.enabled and not path.startswith(self._always_limited):
            return await call_next(request)

        client_key = self._get_client_key(request)
        now = time.time()
        window_start = now - 60.0
        burst_start = now - 1.0

        try:
            r = self._get_redis()
            pipe = r.pipeline()
            # Remove expired entries
            pipe.zremrangebyscore(client_key, 0, window_start)
            # Count requests in last minute
            pipe.zcard(client_key)
            # Count requests in last second (burst)
            pipe.zcount(client_key, burst_start, "+inf")
            # Add current request
            pipe.zadd(client_key, {f"{now}:{uuid.uuid4().hex[:8]}": now})
            # Set TTL so keys auto-expire
            pipe.expire(client_key, 120)
            results = await pipe.execute()

            minute_count = results[1]
            burst_count = results[2]
        except Exception:
            # Redis down.
            # SECURITY: fail CLOSED on /auth/* — otherwise an
            # attacker who DoS-es Redis would simultaneously defeat the
            # global per-IP burst limit AND the endpoint-level credential
            # stuffing guards. For every other route we still fail open
            # so a Redis blip doesn't take the whole site down.
            if request.url.path.startswith(self.auth_path_prefix):
                logger.error(
                    "Rate limiter Redis unavailable on auth route %s; failing closed",
                    request.url.path,
                )
                return JSONResponse(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    content={
                        "error": {
                            "code": 503,
                            "message": (
                                "Authentication temporarily unavailable. Please retry shortly."
                            ),
                        }
                    },
                    headers={"Retry-After": "10"},
                )
            logger.debug("Rate limiter Redis unavailable, allowing request")
            return await call_next(request)

        # Check burst limit
        if burst_count >= self.burst_limit:
            self._tell(client_key, path, "burst", now)
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "detail": "Rate limit exceeded (burst)",
                    "retry_after": 1,
                },
                headers={"Retry-After": "1"},
            )

        # Check per-minute limit
        if minute_count >= self.requests_per_minute:
            self._tell(client_key, path, "minute", now)
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={
                    "detail": "Rate limit exceeded",
                    "retry_after": 60,
                },
                headers={"Retry-After": "60"},
            )

        # Preserve the result of THIS admission for an owned outer timeout.
        # Do not perform a second Redis check or consume another request slot.
        rate_headers = {
            "X-RateLimit-Limit": str(self.requests_per_minute),
            "X-RateLimit-Remaining": str(max(0, self.requests_per_minute - minute_count - 1)),
        }
        request.scope["freesdn.rate_limit_headers"] = rate_headers
        response = await call_next(request)
        response.headers.update(rate_headers)
        return response


# ===========================================
# Global Exception Handler
# ===========================================

from asyncpg import exceptions as asyncpg_exc
from fastapi import HTTPException
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import DataError as SADataError
from sqlalchemy.exc import DBAPIError

from app.adapters.exceptions import (
    AdapterAuthenticationError,
    AdapterConfirmationRequiredError,
    AdapterConnectionError,
    AdapterError,
    AdapterNotFoundError,
    AdapterOutcomeUnknownError,
    AdapterRateLimitError,
    AdapterReadOnlyError,
    AdapterTimeoutError,
    CapabilityNotSupportedError,
    leaves_outcome_unknown,
    outcome_unknown_cause,
)

#: Said for a write whose outcome is unknown when the error's own text is not shown.
_OUTCOME_UNKNOWN_TEXT = (
    "The device may have made this change: its answer was lost. Check the device "
    "before trying again."
)


def _outcome_unknown_response(request: Request, exc: Exception) -> JSONResponse:
    """A write the device may have made: 502 with ``type`` ``outcome_unknown``, so the
    page says to check the device before trying again; read as a plain 502 (or as the
    timeout that stopped it) it invited a retry of a write that was made (SORT row 109).
    An adapter's error says what it knows; any other's text is not shown."""
    request_id = getattr(request.state, "request_id", None)
    logger.warning(
        "Adapter write outcome unknown: %s", type(exc).__name__, extra={"request_id": request_id}
    )
    # An error raised over the one that left the write unknown says neither its own
    # text ("Failed to update PTZ tour" read as a refusal) nor the inner error's, which
    # its caller chose not to show (it can hold the controller's address with a login,
    # 12-18): the fixed text. The error itself says what it knows.
    cause = outcome_unknown_cause(exc) or exc
    if cause is not exc:
        message = _OUTCOME_UNKNOWN_TEXT
    elif isinstance(exc, AdapterError):
        message = reply_text(exc) or _OUTCOME_UNKNOWN_TEXT
    elif isinstance(exc, HTTPException):
        message = reply_text(str(exc.detail)) if exc.detail else _OUTCOME_UNKNOWN_TEXT
    else:
        message = _OUTCOME_UNKNOWN_TEXT
    return JSONResponse(
        status_code=status.HTTP_502_BAD_GATEWAY,
        content={
            "error": {
                "code": 502,
                "type": "outcome_unknown",
                "message": message,
                "request_id": request_id,
            }
        },
    )


def _unknown_outcome_first(handler: Callable[..., Any]) -> Callable[..., Awaitable[Any]]:
    """``handler``, answering first an error after which a write's outcome is unknown."""

    @functools.wraps(handler)
    async def answer(request: Request, exc: Exception) -> Any:
        if leaves_outcome_unknown(exc):
            return _outcome_unknown_response(request, exc)
        result = handler(request, exc)
        if inspect.isawaitable(result):
            result = await result
        return result

    return answer


def setup_exception_handlers(app: FastAPI) -> None:
    """Configure global exception handlers."""

    # Imported inside the function: app.modules.firewall imports models, which
    # import the DB metadata, and pulling that at module scope here would
    # invert the import order the app relies on at startup.
    from app.modules.firewall.service import FirewallError

    # ── Adapter exceptions → structured HTTP responses ────────────────

    @app.exception_handler(AdapterOutcomeUnknownError)
    async def adapter_outcome_unknown_handler(
        request: Request, exc: AdapterOutcomeUnknownError
    ) -> JSONResponse:
        """A write the device may have made → 502, type outcome_unknown."""
        return _outcome_unknown_response(request, exc)

    @app.exception_handler(AdapterConnectionError)
    async def adapter_connection_handler(
        request: Request, exc: AdapterConnectionError
    ) -> JSONResponse:
        """Gateway/adapter unreachable → 502 Bad Gateway."""
        request_id = getattr(request.state, "request_id", None)
        logger.warning("Adapter connection error: %s", exc, extra={"request_id": request_id})
        return JSONResponse(
            status_code=status.HTTP_502_BAD_GATEWAY,
            content={
                "error": {
                    "code": 502,
                    "type": "adapter_connection_error",
                    "message": reply_text(exc),
                    "request_id": request_id,
                }
            },
        )

    @app.exception_handler(AdapterAuthenticationError)
    async def adapter_auth_handler(
        request: Request, exc: AdapterAuthenticationError
    ) -> JSONResponse:
        """Bad credentials for the upstream device → 502 with auth hint."""
        request_id = getattr(request.state, "request_id", None)
        logger.warning("Adapter auth error: %s", exc, extra={"request_id": request_id})
        return JSONResponse(
            status_code=status.HTTP_502_BAD_GATEWAY,
            content={
                "error": {
                    "code": 502,
                    "type": "adapter_authentication_error",
                    "message": reply_text(exc),
                    "request_id": request_id,
                }
            },
        )

    @app.exception_handler(AdapterNotFoundError)
    async def adapter_not_found_handler(
        request: Request, exc: AdapterNotFoundError
    ) -> JSONResponse:
        """Resource not found on the upstream device → 404."""
        request_id = getattr(request.state, "request_id", None)
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={
                "error": {
                    "code": 404,
                    "type": "adapter_not_found",
                    "message": reply_text(exc),
                    "request_id": request_id,
                }
            },
        )

    @app.exception_handler(AdapterTimeoutError)
    async def adapter_timeout_handler(request: Request, exc: AdapterTimeoutError) -> JSONResponse:
        """Upstream device timed out → 504 Gateway Timeout."""
        request_id = getattr(request.state, "request_id", None)
        logger.warning("Adapter timeout: %s", exc, extra={"request_id": request_id})
        return JSONResponse(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            content={
                "error": {
                    "code": 504,
                    "type": "adapter_timeout",
                    "message": reply_text(exc),
                    "request_id": request_id,
                }
            },
        )

    @app.exception_handler(AdapterRateLimitError)
    async def adapter_rate_limit_handler(
        request: Request, exc: AdapterRateLimitError
    ) -> JSONResponse:
        """Upstream device rate-limited us → 429."""
        request_id = getattr(request.state, "request_id", None)
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={
                "error": {
                    "code": 429,
                    "type": "adapter_rate_limit",
                    "message": reply_text(exc),
                    "request_id": request_id,
                }
            },
        )

    from app.services.adapter_preflight_common import ConfirmationRequiredError

    @app.exception_handler(ConfirmationRequiredError)
    @app.exception_handler(AdapterConfirmationRequiredError)
    async def adapter_confirmation_required_handler(
        request: Request, exc: AdapterConfirmationRequiredError | ConfirmationRequiredError
    ) -> JSONResponse:
        """Destructive op needs explicit confirmation → 409 Conflict.

        type=confirmation_required lets the UI detect this, show a type-to-confirm
        dialog, and resubmit with the parameter confirm_with names set to true (E1001).
        Without the field no single parameter is known to answer it. More specific than
        the AdapterError catch-all, so FastAPI routes here.
        """
        request_id = getattr(request.state, "request_id", None)
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "error": {
                    "code": 409,
                    "type": "confirmation_required",
                    **({"confirm_with": exc.confirm_with} if exc.confirm_with else {}),
                    # Own fixed text (no raise passes a device's or a library's text)
                    # that the confirm dialog shows; reply_text would hide some of it.
                    "message": exc.detail if isinstance(exc, HTTPException) else str(exc),
                    "request_id": request_id,
                }
            },
        )

    @app.exception_handler(AdapterReadOnlyError)
    async def adapter_read_only_handler(
        request: Request, exc: AdapterReadOnlyError
    ) -> JSONResponse:
        """Write refused by the ADAPTER_READ_ONLY safety → 403 Forbidden.

        This is a policy refusal, NOT a server fault: the write was blocked
        before it reached the device. Surfacing it as 403 (with the
        set-the-flag guidance) keeps a safe, expected refusal from looking
        like an opaque 500/502 crash. More specific than the AdapterError
        catch-all below, so FastAPI routes read-only errors here.
        """
        request_id = getattr(request.state, "request_id", None)
        logger.info("Adapter write refused (read-only): %s", exc, extra={"request_id": request_id})
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "error": {
                    "code": 403,
                    "type": "adapter_read_only",
                    "message": reply_text(exc),
                    "request_id": request_id,
                }
            },
        )

    @app.exception_handler(CapabilityNotSupportedError)
    async def capability_not_supported_handler(
        request: Request, exc: CapabilityNotSupportedError
    ) -> JSONResponse:
        """The device or its API cannot do this at all → 501 Not Implemented.

        Raised before any request is sent (e.g. pfSense REST API v2 has no
        firmware or traceroute endpoint), so it is not an upstream fault and
        must not read as a 502. Matches ``raise_for_adapter_result``, which
        answers an adapter's ``NOT_SUPPORTED`` result with 501. More specific
        than the AdapterError catch-all below.
        """
        request_id = getattr(request.state, "request_id", None)
        return JSONResponse(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            content={
                "error": {
                    "code": 501,
                    "type": "capability_not_supported",
                    "message": reply_text(exc),
                    "request_id": request_id,
                }
            },
        )

    @app.exception_handler(FirewallError)
    async def firewall_domain_handler(request: Request, exc: FirewallError) -> JSONResponse:
        """Map the firewall module's domain exceptions to 404, not 500.

        ``FirewallService._verify_device_org`` raises ``DeviceNotFoundError``
        when the given device is not a firewall device in the caller's org. The
        firewall API catches its SIBLINGS -- RuleNotFoundError,
        NATNotFoundError, VPNNotFoundError -- but never that one; it is not
        even imported there. So four write paths (rule create, rule reorder,
        NAT create, VPN create) answered a wrong-or-foreign device id with a
        500 and an opaque "Internal server error".

        Found by driving the live API, not by the suite: the unit tests call the
        service directly and never exercise FastAPI's handler registration.

        404 rather than 400/403 deliberately, matching ``_verify_device_org``'s
        own intent and the site-grant convention elsewhere -- a device in
        another org must not be distinguishable from one that does not exist.
        """
        request_id = getattr(request.state, "request_id", None)
        return JSONResponse(
            status_code=404,
            content={
                "error": {
                    "code": 404,
                    "type": "not_found",
                    "message": reply_text(exc),
                    "request_id": request_id,
                }
            },
        )

    @app.exception_handler(AdapterError)
    async def adapter_generic_handler(request: Request, exc: AdapterError) -> JSONResponse:
        """Catch-all for any other adapter error.

        Default → 502 Bad Gateway (a genuine upstream/device fault). BUT some
        adapter API errors (UniFi / FreePBX / Grandstream ``*APIError``) carry the
        upstream device's own ``status_code``. When that is a CLIENT error (4xx)
        the device rejected the *request itself* — bad input, a conflict, a
        not-found — which is operator-correctable, not a gateway fault. Surfacing
        the real 4xx (e.g. "400 invalid VLAN tag", "409 name already exists")
        instead of an opaque 502 lets the UI show the actual reason and the
        operator fix their input.

        EXCEPT the auth family (401/403/407): a device-side "unauthorized /
        forbidden" means the GATEWAY's stored credentials for the device are
        wrong — it is NOT the operator's own session. Surfacing it as a literal
        401 would trip the SPA's axios interceptor (which token-refreshes on ANY
        401 and logs the operator out if that refresh fails — see
        frontend/src/lib/api/client.ts), signing someone out of FreeSDN over an
        upstream device-credential failure. So those stay 502, like 5xx / missing
        status_code. (UniFi already routes device-401 to AdapterAuthenticationError
        → 502 via the handler above; this guards the other vendors' generic
        ``*APIError`` which can carry 401/403 and reach this catch-all.)
        """
        request_id = getattr(request.state, "request_id", None)
        upstream_status = getattr(exc, "status_code", None)
        _AUTH_FAMILY = (401, 403, 407)
        if (
            isinstance(upstream_status, int)
            and 400 <= upstream_status < 500
            and upstream_status not in _AUTH_FAMILY
        ):
            http_status = upstream_status
            # Client-correctable input error, not a server fault — log at info.
            logger.info(
                "Adapter rejected request (upstream %s): %s",
                upstream_status,
                exc,
                extra={"request_id": request_id},
            )
        else:
            http_status = status.HTTP_502_BAD_GATEWAY
            logger.warning("Adapter error: %s", exc, extra={"request_id": request_id})
        return JSONResponse(
            status_code=http_status,
            content={
                "error": {
                    "code": http_status,
                    "type": "adapter_error",
                    "message": reply_text(exc),
                    "request_id": request_id,
                }
            },
        )

    # ── Standard HTTP exceptions ──────────────────────────────────────

    from app.core.token_blacklist import TokenRevocationUnavailable

    @app.exception_handler(TokenRevocationUnavailable)
    async def revocation_storage_handler(
        request: Request, exc: TokenRevocationUnavailable
    ) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={
                "error": {
                    "code": 503,
                    "message": "Token revocation is temporarily unavailable; the operation was not confirmed",
                    "request_id": getattr(request.state, "request_id", None),
                }
            },
        )

    from app.modules.enablement import ModuleDisabledError

    @app.exception_handler(ModuleDisabledError)
    async def module_disabled_handler(request: Request, exc: ModuleDisabledError) -> JSONResponse:
        """A route of a module this organization disabled -> 403 ``module_disabled``.

        Same envelope as every other HTTP error, plus ``type`` and
        ``module_id``, so the UI can tell "module switched off" from "missing
        permission" (both 403) without matching the sentence. More specific
        than the HTTPException handler below, so FastAPI routes it here.
        """
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": exc.status_code,
                    "type": exc.error_type,
                    "module_id": exc.module_id,
                    "message": reply_text(exc.detail),
                    "request_id": getattr(request.state, "request_id", None),
                }
            },
            headers=exc.headers,
        )

    from app.services.device_live_read import DeviceBusyError, busy_envelope

    @app.exception_handler(DeviceBusyError)
    async def device_busy_handler(request: Request, exc: DeviceBusyError) -> JSONResponse:
        """A device stayed busy and nothing earlier is remembered -> 503 ``device_busy``.

        Same envelope as every other HTTP error, plus ``type``, so the UI tells
        "the device is busy, retry" from any other 503 without matching the
        sentence; ``Retry-After`` says when. The live reads that take their
        turn in DeviceReadTurnMiddleware answer with the same body.
        """
        return JSONResponse(
            status_code=exc.status_code,
            content=busy_envelope(
                reply_text(str(exc.detail)), getattr(request.state, "request_id", None)
            ),
            headers=exc.headers,
        )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        """Handle HTTP exceptions with consistent format."""
        request_id = getattr(request.state, "request_id", None)
        error = {"code": exc.status_code, "message": exc.detail, "request_id": request_id}
        # What an error calls itself, where the UI must tell it from others of its status.
        if error_type := getattr(exc, "error_type", None):
            error["type"] = error_type

        return JSONResponse(
            status_code=exc.status_code, content={"error": error}, headers=exc.headers
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        """Handle validation errors with detailed messages."""
        request_id = getattr(request.state, "request_id", None)

        errors = []
        for error in exc.errors():
            field = ".".join(str(loc) for loc in error["loc"])
            errors.append(
                {
                    "field": field,
                    "message": error["msg"],
                    "type": error["type"],
                }
            )

        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={
                "error": {
                    "code": 422,
                    "message": "Validation error",
                    "details": errors,
                    "request_id": request_id,
                }
            },
        )

    # ── Driver-level DB errors ────────────────────────────────────────

    def _is_client_value_error(exc: DBAPIError) -> bool:
        """True when the database rejected a *value*, not the server's state.

        ``sqlalchemy.exc.DataError`` is what you get from drivers that classify
        SQLSTATE 22xxx themselves. asyncpg never gets that far for an
        out-of-range bind: it raises ``asyncpg.exceptions.DataError`` while
        *encoding* the parameter, before the statement is sent, so the dialect
        wraps it in the generic ``AsyncAdapt_asyncpg_dbapi.Error`` and
        SQLAlchemy classifies it as a bare ``DBAPIError``. Matching on
        ``sqlalchemy.exc.DataError`` alone would therefore never fire against
        this stack -- the original class survives only on ``orig.__cause__``.
        """
        if isinstance(exc, SADataError):
            return True
        cause = getattr(exc.orig, "__cause__", None)
        return isinstance(cause, asyncpg_exc.DataError)

    @app.exception_handler(DBAPIError)
    async def dbapi_error_handler(request: Request, exc: DBAPIError) -> JSONResponse:
        """Bad client value → 400; anything else the driver raises → 500.

        No list endpoint bounds its ``page``/``offset``/``skip`` query param
        (156 of them at last count), so ``(page - 1) * per_page`` above 2**63-1
        reached asyncpg as ``OFFSET $n::BIGINT`` and fell through to the
        generic 500 handler -- including on ``/api/v1/marketplace/plugins``,
        which takes no auth dependency. Bounding the parameter is the real fix
        and is being done route by route; this is the shared floor so the whole
        class answers 4xx instead of 500 in the meantime.
        """
        request_id = getattr(request.state, "request_id", None)

        if not _is_client_value_error(exc):
            # Connection loss, deadlock, constraint violation: a genuine fault.
            # Same body and same full-traceback log as before this handler
            # existed, so nothing regresses for those.
            logger.exception(f"Unhandled exception: {exc}", extra={"request_id": request_id})
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "error": {
                        "code": 500,
                        "message": "Internal server error",
                        "request_id": request_id,
                    }
                },
            )

        # One compact line, deliberately without the statement or a traceback:
        # the 500 path logged the entire SELECT plus an asyncpg stack on every
        # hit, which made an unauthenticated ``?page=<24 digits>`` a cheap
        # log-amplification vector on a public route.
        logger.warning(
            "Rejected out-of-range or malformed value on %s: %s",
            request.url.path,
            type(getattr(exc.orig, "__cause__", None) or exc.orig).__name__,
            extra={"request_id": request_id},
        )
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "error": {
                    "code": 400,
                    "type": "invalid_value",
                    "message": "A supplied value is out of range or invalid for this request.",
                    "request_id": request_id,
                }
            },
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        """Handle unexpected exceptions."""
        request_id = getattr(request.state, "request_id", None)

        logger.exception(f"Unhandled exception: {exc}", extra={"request_id": request_id})

        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": {
                    "code": 500,
                    "message": "Internal server error",
                    "request_id": request_id,
                }
            },
        )

    # An error after which a write's outcome is unknown is answered as one whichever
    # handler its class finds first (UniFi's unsettled 401 is an authentication error
    # first) and whatever error a caller raised over it (12-18 recheck of row 109).
    from fastapi.exceptions import WebSocketRequestValidationError

    for key, handler in list(app.exception_handlers.items()):
        if (
            isinstance(key, type)
            and key is not AdapterOutcomeUnknownError
            and key is not WebSocketRequestValidationError
        ):
            app.exception_handlers[key] = _unknown_outcome_first(handler)


# ===========================================
# Middleware Setup Helper
# ===========================================


_MB = 1024 * 1024

# Only the operation's actual upload action receives this separate wire bound.
# JSON commands/status and similarly named paths keep the control-plane ceiling.
# The private parser still narrows it to the intent's declared payload size.
_RELEASE_OPERATION_UPLOAD_PATH = re.compile(
    r"/api/v1/agents/release-operations/"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/upload/?\Z"
)
_RELEASE_OPERATION_UPLOAD_MAX_BYTES = 500 * _MB + 300 * 1024 + 65536

# What else may be larger than a control-plane write: these calls, by method and whole path.
# It was a list of prefixes for every method. FastAPI reads the JSON body of a route before
# it asks who sends it, so any other route under one of them held gigabytes of a stranger in
# memory (E1913). A web server compares a shortened address and hands on the one that was
# written, so ours compare that one, and this does it again for any other in front of the
# API: as the router does. A call that is not listed keeps the general limit.
#
# Each upload checks its caller before it reads its form (``core/upload_form.py``), has the
# limit of its file there, and answers with it. Here is that limit with room for the form.
_LARGE_BODIES: tuple[tuple[re.Pattern[str], int], ...] = tuple(
    (re.compile(rf"/api/v1/{path}/?\Z"), limit)
    for path, limit in (
        (r"setup/restore", 201 * _MB),
        (r"firmware/upload", 501 * _MB),
        (r"backups/import", 51 * _MB),
        (r"data/imports(/validate)?", 51 * _MB),
        (r"plugins/(install|[^/]+/upgrade)", 51 * _MB),
        # The UI takes an ISO of 4 GiB, the limit of its route (release gate 20).
        (r"hypervisor/controllers/[^/]+/nodes/[^/]+/storage/[^/]+/upload", 4097 * _MB),
        # No upload: JSON with a file of up to 1 MB, of which a character can take six bytes.
        (r"hypervisor/controllers/[^/]+/nodes/[^/]+/qemu/[^/]+/agent/file-write", 7 * _MB),
    )
)


def _largest_body(method: str, path: str, otherwise: int) -> int:
    """How many bytes the body of this call may have."""
    if method != "POST":
        return otherwise
    if _RELEASE_OPERATION_UPLOAD_PATH.fullmatch(path):
        return _RELEASE_OPERATION_UPLOAD_MAX_BYTES
    return next((limit for call, limit in _LARGE_BODIES if call.fullmatch(path)), otherwise)


class _RequestBodyTooLarge(Exception):
    """An overflow, or a body that does not come, is a failed receive, never a normal end of
    the request."""


def _only_body_limit_errors(error: BaseException) -> bool:
    if isinstance(error, _RequestBodyTooLarge):
        return True
    return isinstance(error, BaseExceptionGroup) and all(
        _only_body_limit_errors(e) for e in error.exceptions
    )


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject requests whose body exceeds ``max_bytes``.

    Backstop against DoS / DB-bloat via huge stage payloads. Pydantic
    bounds ``notes`` and ``target_id`` per-field, but ``payload`` is a
    free-form dict — without a body cap a writer could POST 100 MB of
    JSON to ``/changes/{feature}`` and inflate
    ``adapter_pending_changes`` indefinitely.

    The cap is enforced two ways:
      1. A fast ``Content-Length`` pre-check that rejects an oversize
         declared body before the handler runs.
      2. A streaming byte counter wrapped around the ASGI ``receive``
         channel. This catches a chunked / streaming request that omits
         ``Content-Length`` entirely (the header-only check would let
         that bypass the cap), and it aborts as soon as the *running*
         total crosses the limit — without ever buffering the whole body
         in memory.

    1 MB is generous for any single Omada config op; the typical
    payload is < 4 KB.

    That is for a caller with a credential of ours. Anybody else has
    ``BEFORE_SIGN_IN``, on every route: FastAPI reads a JSON body before it
    asks who sends it, and parsed it takes many times its size (E1935). The
    uploads of ``_LARGE_BODIES`` are not asked here: each checks its caller
    before it reads anything.

    A body whose first ``BEFORE_SIGN_IN`` bytes do not come in time ends its request too
    (E1939).
    """

    def __init__(self, app: ASGIApp, max_bytes: int = 1_048_576) -> None:
        super().__init__(app)
        self.max_bytes = max_bytes

    async def dispatch(self, request: Request, call_next):  # type: ignore[override]
        # Upload routes carry their own (larger, precise) limit; the global cap
        # is sized for JSON control-plane writes and would otherwise win.
        listed = _largest_body(request.method, request.scope["path"], 0)
        max_bytes = listed or self.max_bytes
        known = bool(listed)

        async def refusal(size: int) -> JSONResponse | None:
            """Why a body of this size is not taken from this caller, or ``None``."""
            nonlocal known
            if size > max_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": (f"request body exceeds {max_bytes}-byte limit")},
                )
            if size <= BEFORE_SIGN_IN or known:
                return None
            known = await is_known(request)
            if known:
                return None
            # 401, as the route would say: a page whose session has just ended renews it
            # and sends the change again.
            message = f"Sign in first. A request of more than {BEFORE_SIGN_IN // 1024} KB needs it."
            return JSONResponse(
                status_code=401,
                content={"error": {"code": 401, "message": message}},
                headers={"WWW-Authenticate": "Bearer"},
            )

        # 1. Fast path: reject an oversize *declared* Content-Length up front.
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                declared = int(cl)
            except ValueError:
                # Bad header — let the framework reject it normally.
                declared = 0
            if refused := await refusal(declared):
                return refused

        # 2. Streaming guard: wrap ``receive`` to count actual body bytes so a
        # chunked / Content-Length-less request can't slip past the cap. We
        # fail the receive on breach: a synthetic normal EOF could let a
        # handler parse a valid prefix and commit before its response becomes
        # 413. Actual handlers must propagate failed reads or roll back them.
        #
        # The body is streamed lazily by whoever first consumes it downstream
        # (Starlette's BaseHTTPMiddleware reads it via this request's
        # ``_receive``), so wrapping ``_receive`` here — before any
        # consumption — means every actual body chunk is counted as it
        # arrives, with no full-body buffering.
        original_receive = request.receive
        total = 0
        overflow: JSONResponse | None = None
        waited, ended = 0.0, False

        async def next_message() -> Any:
            """The next part, waited for as long as the first part may still take."""
            nonlocal waited, overflow
            if ended or total > BEFORE_SIGN_IN:
                return await original_receive()
            since = time.monotonic()
            try:
                async with asyncio.timeout(FIRST_PART_WITHIN_SECONDS - waited) as limit:
                    return await original_receive()
            except TimeoutError:
                if not limit.expired():
                    raise
                message = "The request did not arrive in time. Send it again."
                overflow = JSONResponse(
                    status_code=408,
                    content={"error": {"code": 408, "message": message}},
                    headers={"Connection": "close"},
                )
                raise _RequestBodyTooLarge("The request body did not arrive") from None
            finally:
                waited += time.monotonic() - since

        async def limited_receive() -> Any:
            nonlocal total, overflow, ended
            if overflow is not None:
                raise _RequestBodyTooLarge("Request body limit exceeded")
            message = await next_message()
            ended = not message.get("more_body", False)
            if message.get("type") == "http.request":
                total += len(message.get("body", b"") or b"")
                overflow = await refusal(total)
                if overflow is not None:
                    # Do not deliver the overflowing chunk, forge completion
                    # or accept another receive after the failure.
                    raise _RequestBodyTooLarge("Request body limit exceeded")
            return message

        request._receive = limited_receive  # type: ignore[attr-defined]

        try:
            response = await call_next(request)
        except Exception as error:
            # AnyIO may wrap receive failures. Never suppress cancellation or
            # an unrelated/mixed failure merely because overflow also occurred.
            if overflow is None or not _only_body_limit_errors(error):
                raise
            return overflow
        return response if overflow is None else overflow


# Bumped whenever routes are added to a RUNNING app, which today means plugin
# installation. TrailingSlashNormalizeMiddleware builds its path cache lazily on
# the first request and then never rebuilds it, so routes mounted afterwards are
# invisible to it: a freshly installed plugin answered /my-plugin/ but 404'd on
# /my-plugin until the next process restart, which looks exactly like a broken
# plugin. An int is enough -- the middleware compares the epoch it built at
# against this one and rebuilds when they differ.
_ROUTE_EPOCH = 0


def invalidate_route_cache() -> None:
    """Tell the trailing-slash normalizer that the route table has changed.

    Call this after mounting routes on an app that is already serving.
    """
    global _ROUTE_EPOCH
    _ROUTE_EPOCH += 1


class TrailingSlashNormalizeMiddleware(BaseHTTPMiddleware):
    """Make trailing-slash spelling client-irrelevant.

    Why this exists: FastAPI's built-in ``redirect_slashes=True`` emits a
    307 with the *internal* host in the ``Location`` header when running
    behind a reverse proxy (Vite dev / nginx / Traefik / k8s ingress).
    The browser then tries to resolve ``http://api:8000/...`` (the
    docker-internal alias) and the request hangs forever as "pending".
    Turning the FastAPI redirect off (``redirect_slashes=False``) stops
    the leak but ``/sites`` would now 404 because the registered route
    is ``/sites/``.

    This middleware consults the actual route table once and builds a
    set of canonical paths. On each request, if the incoming path
    doesn't match any registered route but a slash-flipped version
    does, we rewrite the request scope's ``path`` to the canonical
    spelling before routing — both ``/sites`` and ``/sites/`` reach
    the same handler with no client-visible redirect.

    This cache contains static paths only. Dynamic-segment routes keep their
    registered spelling and remain the router's responsibility.

    The OpenAPI docs / static asset paths are passed through untouched.
    """

    def __init__(self, app: Any) -> None:
        super().__init__(app)
        # Caches populated lazily from the live app instance the first
        # time we see a request — the app's router isn't fully wired
        # at __init__ time when the middleware is constructed.
        self._slash_paths: set[str] | None = None  # exact paths ending in /
        self._no_slash_paths: set[str] | None = None  # exact paths NOT ending in /
        self._built_epoch: int = -1  # epoch the caches above were built at

    @staticmethod
    def _static_route_paths(
        routes: Sequence[Any], prefix: str = "", include_in_schema: bool = True
    ) -> Iterator[str]:
        """Read path metadata without constructing response models or schemas.

        The pinned FastAPI version retains included routers and their prefix/
        visibility context instead of flattening ``app.routes``. Traverse those
        original definitions, preserving the same visibility boundary as the
        previous OpenAPI inventory. Tests compare the complete application path
        set with its schema and exercise nested prefixes and plugin invalidation.
        """
        for route in routes:
            router = getattr(route, "original_router", None)
            context = getattr(route, "include_context", None)
            if router is not None and context is not None:
                yield from TrailingSlashNormalizeMiddleware._static_route_paths(
                    router.routes,
                    prefix + context.prefix,
                    include_in_schema and context.include_in_schema,
                )
            elif isinstance(route, APIRoute) and include_in_schema and route.include_in_schema:
                path = prefix + route.path
                if "{" not in path:
                    yield path

    def _ensure_route_caches(self, scope_app: Any) -> None:
        if self._slash_paths is not None and self._built_epoch == _ROUTE_EPOCH:
            return
        built_at = _ROUTE_EPOCH  # read once, so a bump mid-build is not lost
        slash: set[str] = set()
        no_slash: set[str] = set()
        try:
            # Generating the complete OpenAPI document here synchronously blocks
            # the first request on every new worker, even a liveness check. Path
            # normalization needs only route metadata, not Pydantic schemas.
            if self._built_epoch != -1:
                # Dynamic registration must still invalidate the documentation
                # cache; the docs endpoint rebuilds it when explicitly requested.
                scope_app.openapi_schema = None
            for path in self._static_route_paths(scope_app.routes):
                if path.endswith("/") and len(path) > 1:
                    slash.add(path)
                else:
                    no_slash.add(path)
        except Exception:
            # Never let route introspection failure poison the request
            # path. If something goes wrong we just degrade to no-op.
            pass
        self._slash_paths = slash
        self._no_slash_paths = no_slash
        self._built_epoch = built_at

    async def dispatch(self, request: Request, call_next):
        path = request.scope.get("path", "")
        # OpenAPI/swagger UI and any static asset under /docs/ keep
        # whatever slash they came in with — they're not API endpoints.
        if path.startswith("/api/v1/docs") or path.startswith("/static"):
            return await call_next(request)

        self._ensure_route_caches(request.app)
        slash_paths = self._slash_paths or set()
        no_slash_paths = self._no_slash_paths or set()

        # Path matches an existing route exactly: pass through.
        if path in slash_paths or path in no_slash_paths:
            return await call_next(request)

        # No exact match: try the slash-flipped variant. The signature of a plugin's call is
        # over the address that was sent, so that one is kept beside it (E1944).
        if path.endswith("/"):
            stripped = path.rstrip("/") or "/"
            if stripped in no_slash_paths:
                request.scope["path"] = stripped
                request.scope["freesdn.path_sent"] = path
                if "raw_path" in request.scope:
                    raw = request.scope["raw_path"] or b""
                    if raw.endswith(b"/") and len(raw) > 1:
                        request.scope["raw_path"] = raw.rstrip(b"/")
        else:
            added = path + "/"
            if added in slash_paths:
                request.scope["path"] = added
                request.scope["freesdn.path_sent"] = path
                if "raw_path" in request.scope:
                    raw = request.scope["raw_path"] or b""
                    if not raw.endswith(b"/"):
                        request.scope["raw_path"] = raw + b"/"

        return await call_next(request)


class UnhandledExceptionMiddleware:
    """Answer an exception no handler took with the usual 500, and keep the connection.

    The catch-all ``@app.exception_handler(Exception)`` runs in Starlette's
    ``ServerErrorMiddleware``, which sends the 500 and then re-raises so the server
    can log it. Uvicorn answers a re-raise after the response by closing the
    connection, and the reverse proxy had often already sent the next request on
    it: when that request was not safe to retry (a POST), it answered 502. On the
    lab (2026-12-10) every POST straight after a 500 got a 502, 4 of 4, whoever
    sent it. Caught here, inside the request-ID, logging and CORS middlewares,
    the 500 is an ordinary response: same body, same log line, connection kept.
    An exception after the response has started is re-raised as before; nothing
    else can be sent then.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def _send(message: Any) -> None:
            nonlocal started
            if message.get("type") == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, _send)
        except Exception as exc:
            if started:
                raise
            if leaves_outcome_unknown(exc):
                # A write the device may have made, under an error no handler takes (a
                # caller's own RuntimeError, the database failing to record it): the
                # catch-all handler runs outside this middleware, so this answered a
                # plain 500 (12-18). Answered as the handlers answer it.
                logger.error(
                    "Unhandled %s over a write whose outcome is unknown",
                    type(exc).__name__,
                    exc_info=exc,
                    extra={"request_id": getattr(Request(scope).state, "request_id", None)},
                )
                answer = _outcome_unknown_response(Request(scope), exc)
                await answer(scope, receive, send)
                return
            request_id = getattr(Request(scope).state, "request_id", None)
            logger.exception(f"Unhandled exception: {exc}", extra={"request_id": request_id})
            response = JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={
                    "error": {
                        "code": 500,
                        "message": "Internal server error",
                        "request_id": request_id,
                    }
                },
            )
            await response(scope, receive, send)


def setup_middleware(
    app: FastAPI,
    enable_rate_limiting: bool = True,
    *,
    auth_path_prefix: str | None = None,
) -> None:
    """Add all middleware to the FastAPI app."""

    # Order matters - first added = outermost = runs first/last

    # 0. An unhandled exception answers 500 here instead of closing the connection
    # (Starlette makes the last-added middleware the outermost, so this one sits
    # inside every middleware below).
    app.add_middleware(UnhandledExceptionMiddleware)

    # What the audit records of a request say of it (inside the request ID, which is part).
    app.add_middleware(AuditContextMiddleware)

    # 1. Request ID (outermost)
    app.add_middleware(RequestIDMiddleware)

    # 2. Request logging
    app.add_middleware(RequestLoggingMiddleware)

    # 3. Path normalisation — strip trailing slashes BEFORE routing so
    # both ``/foo`` and ``/foo/`` reach the same handler without the
    # 307-redirect-leak through ``http://api:8000/...``. Must come
    # before route resolution; placed early in the chain.
    app.add_middleware(TrailingSlashNormalizeMiddleware)

    # 4. Body-size cap — reject oversize requests before they hit
    # CSRF / route handlers / the staging service.
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=1_048_576)

    # 5. CSRF protection (inside rate limiting, outside route handlers)
    app.add_middleware(CSRFMiddleware)

    # 6. Rate limiting — production-tunable via RATE_LIMIT_RPM /
    # RATE_LIMIT_BURST (see config.py). Generous defaults so a busy SPA and
    # multiple users behind one NAT egress IP aren't 429'd; the bucket is
    # keyed per-authenticated-user when an access cookie is present (falling
    # back to per-IP). The stricter per-auth-endpoint limits are enforced
    # separately and are unaffected by these knobs.
    if enable_rate_limiting:
        from app.core.config import settings

        app.add_middleware(
            RateLimitMiddleware,
            requests_per_minute=settings.RATE_LIMIT_RPM,
            burst_limit=settings.RATE_LIMIT_BURST,
            auth_path_prefix=auth_path_prefix,
            enabled=settings.RATE_LIMIT_ENABLED,
        )

    # Setup exception handlers
    setup_exception_handlers(app)
