# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Authentication Endpoints
======================================

JWT-based authentication with access and refresh tokens.
"""

import asyncio
import logging
import time
import uuid as _uuid
from collections import defaultdict
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy import and_, func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.audit_context import client_address
from app.core.config import settings
from app.core.metrics import auth_events_total
from app.core.organization_access import WRONG_LOGIN, organization_admits
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    get_password_hash,
    validate_password_strength,
    verify_password,
    verify_token,
    verify_totp_single_use,
)
from app.core.security_utils import decrypt_field, encrypt_field, field_encrypted_at
from app.db import get_session
from app.models import Organization, User
from app.schemas import (
    BrowserAuthResponse,
    LoginRequest,
    MfaChallengeResponse,
    MfaDisableRequest,
    MfaEnableRequest,
    MfaLoginRequest,
    MfaSetupRequest,
    MfaSetupResponse,
    OwnUserResponse,
    PasswordChangeRequest,
    PasswordResetConfirmSchema,
    PasswordResetRequestSchema,
    ProfileUpdateRequest,
    RefreshTokenRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
)

if TYPE_CHECKING:  # pragma: no cover - typing only; runtime imports stay local
    from app.models import UserSession

router = APIRouter()

logger = logging.getLogger(__name__)

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl=f"{settings.API_V1_PREFIX}/auth/token",
    auto_error=False,
)


# ═══════════════════════════════════════════════════════════════════════
# Timing-attack mitigation
# ═══════════════════════════════════════════════════════════════════════
# Login-style endpoints must spend the same CPU time whether or not the
# user exists, otherwise an attacker can enumerate valid usernames/emails
# by measuring response latency.  Argon2id with our configured parameters
# takes ~300 ms — plenty of signal if the short-circuit branch returns
# instantly.  We fix this by always running a verify() call against a
# pre-computed dummy hash on the "user is None" / locked / other-failure
# branches.
#
# SECURITY: the dummy hash MUST use the same algorithm and parameters as
# real passwords, so timing is identical.  It is computed lazily on first
# use (not at import time) to avoid a startup-time side channel and to
# dodge circular-import hazards with app.core.security.
_DUMMY_PASSWORD_HASH: str | None = None


def _get_dummy_hash() -> str:
    """Return a pre-computed Argon2id hash for timing-safe login failure.

    The hash is computed once on first call and cached.  Subsequent calls
    reuse the same hash so every timing-safe verify() path does exactly
    the same amount of work as a real password check.
    """
    global _DUMMY_PASSWORD_HASH
    if _DUMMY_PASSWORD_HASH is None:
        # Use the public helper (formerly used the pwd_context global,
        # which the passlib → argon2-cffi migration removed).
        from app.core.security import get_password_hash

        _DUMMY_PASSWORD_HASH = get_password_hash("this-is-a-dummy-password-not-a-real-credential")
    return _DUMMY_PASSWORD_HASH


def _dummy_verify(plain_password: str) -> None:
    """Waste CPU verifying against the dummy hash.

    Called on any login-failure branch where the user does not exist (or
    is locked out, etc.) so attackers cannot distinguish failure modes
    via response-time measurements.  Result is intentionally discarded.
    """
    from app.core.security import verify_password

    # verify_password swallows all exceptions internally and returns a
    # bool; we discard the bool because the GOAL is to spend the time,
    # not to learn the answer.
    verify_password(plain_password, _get_dummy_hash())


# ═══════════════════════════════════════════════════════════════════════
# Auth-specific rate limiting (Redis-backed, per-IP)
# ═══════════════════════════════════════════════════════════════════════
# The global RateLimitMiddleware allows RATE_LIMIT_RPM req/min (default 600,
# see app/core/config.py), but login/reset endpoints need a much stricter limit
# to prevent credential stuffing.
# Uses Redis INCR+EXPIRE so the limit works across multiple workers.

_AUTH_RATE_LIMIT = 5  # max attempts per 60-second window per IP
_AUTH_RATE_WINDOW = 60  # seconds

# Per-username sliding window (defence against distributed credential
# stuffing across thousands of IPs). 20 failed attempts per 5 minutes
# keyed on the *username submitted* (NOT a real account) — so it cannot
# be used by an attacker to lock real users out of their accounts; the
# response on lockout is still the generic "invalid credentials" 401 so
# this is not an account-enumeration oracle.
_AUTH_USER_RATE_LIMIT = 20  # max failed attempts per username
_AUTH_USER_RATE_WINDOW = 300  # 5-minute sliding window

_fallback_rate: dict[str, list[float]] = defaultdict(list)
_fallback_user_rate: dict[str, list[float]] = defaultdict(list)
_FALLBACK_MAX = 10000  # max tracked IPs/usernames


def _is_auth_path(path: str | None) -> bool:
    """Return True for the small set of auth-flow paths that must fail
    closed instead of fail-open when Redis is unavailable. Defence against
    a Redis-DoS bypassing credential-stuffing protections."""
    if not path:
        return False
    return path.startswith("/api/v1/auth/") or path == "/api/v1/auth"


async def check_auth_rate_limit(
    ip: str, path: str | None = None, *, fail_closed: bool = False
) -> None:
    """Raise 429 if login attempts exceed 5/minute for this IP.

    Uses Redis INCR with TTL so the counter works across all workers.
    When Redis is unavailable on an /auth/* route, or for a caller that asks
    with fail_closed (a password check outside /auth/), fail CLOSED (503)
    rather than silently allowing the request — otherwise an attacker who
    can DoS Redis defeats both the per-IP and per-username credential
    stuffing protections.

    The per-username sliding window is enforced separately by
    ``check_auth_user_rate_limit`` so the failure modes can be reported
    with a generic 401 (preventing user enumeration via 429 oracle).
    """
    try:
        from app.core.redis_client import get_async_redis

        r = get_async_redis(decode_responses=True)
        key = f"auth:ratelimit:{ip}"
        count = await r.incr(key)
        if count == 1:
            # First request in window — set TTL
            await r.expire(key, _AUTH_RATE_WINDOW)
        await r.aclose()

        if count > _AUTH_RATE_LIMIT:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many login attempts. Try again later.",
            )
    except HTTPException:
        raise  # Re-raise 429 as-is
    except Exception:
        # Redis unavailable.
        # SECURITY: credential-stuffing
        # protections must NOT be silently dropped just because Redis is
        # down. For /auth/* routes return 503 so the attacker can't ride
        # past the gate by DoS-ing Redis. For non-auth callers (none in
        # the current codebase, but defence in depth) we still fall back
        # to the in-memory bucket.
        if fail_closed or _is_auth_path(path):
            logger.error(
                "Redis unavailable for auth rate limiting on %s; failing closed",
                path,
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Authentication temporarily unavailable. Please retry shortly.",
            )

        logger.warning("Redis unavailable for auth rate limiting; using in-memory fallback")
        now = time.time()
        timestamps = _fallback_rate[ip]
        # Clean expired entries
        timestamps[:] = [t for t in timestamps if now - t < _AUTH_RATE_WINDOW]
        if len(timestamps) >= _AUTH_RATE_LIMIT:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many login attempts. Try again later.",
            )
        timestamps.append(now)
        # Evict oldest IPs if too many tracked
        if len(_fallback_rate) > _FALLBACK_MAX:
            oldest_ip = min(
                _fallback_rate, key=lambda k: _fallback_rate[k][-1] if _fallback_rate[k] else 0
            )
            del _fallback_rate[oldest_ip]


def _normalize_username(identifier: str) -> str:
    """Lowercased, trimmed username/email used as rate-limit bucket key.

    Bucketing by submitted identifier — NOT by resolved User — so this
    cannot be exploited to lock real accounts out, and so attackers who
    cycle case (Alice / alice / ALICE) all collide into one bucket.
    """
    return (identifier or "").strip().lower()


async def check_auth_user_rate_limit(identifier: str) -> bool:
    """Per-username sliding window for failed-login attempts.

    Returns True if the submitted identifier has exceeded the global
    per-username failure budget (20 fails / 5 min). Callers MUST present
    a generic "invalid credentials" 401 to the user when this returns
    True — never reveal that a rate limit is active, since doing so
    would be an account-existence oracle.

    Counter is decremented (effectively reset) by
    ``reset_auth_user_rate_limit`` on successful authentication.
    Failures are recorded by ``record_auth_user_failure``.
    """
    key = _normalize_username(identifier)
    if not key:
        return False

    try:
        from app.core.redis_client import get_async_redis

        r = get_async_redis(decode_responses=True)
        try:
            now_ts = time.time()
            window_start = now_ts - _AUTH_USER_RATE_WINDOW
            zkey = f"auth:user:{key}:fail_count"
            async with r.pipeline() as pipe:
                pipe.zremrangebyscore(zkey, "-inf", window_start)
                pipe.zcard(zkey)
                results = await pipe.execute()
        finally:
            await r.aclose()
        count = int(results[1] or 0)
        return count >= _AUTH_USER_RATE_LIMIT
    except Exception:
        # Redis down — use in-memory fallback. We intentionally do NOT
        # fail closed here. Failing closed on the per-username bucket
        # would be a remotely-triggerable account lockout (attacker sends
        # 1 request, Redis is down → real user gets 401s for 5 minutes).
        # The per-IP path already fails closed for the /auth/* surface,
        # so total bypass is still prevented.
        now = time.time()
        ts = _fallback_user_rate[key]
        ts[:] = [t for t in ts if now - t < _AUTH_USER_RATE_WINDOW]
        if len(_fallback_user_rate) > _FALLBACK_MAX:
            oldest_user = min(
                _fallback_user_rate,
                key=lambda k: _fallback_user_rate[k][-1] if _fallback_user_rate[k] else 0,
            )
            del _fallback_user_rate[oldest_user]
        return len(ts) >= _AUTH_USER_RATE_LIMIT


async def record_auth_user_failure(identifier: str) -> None:
    """Record a failed-login event in the per-username sliding window."""
    key = _normalize_username(identifier)
    if not key:
        return
    try:
        from app.core.redis_client import get_async_redis

        r = get_async_redis(decode_responses=True)
        try:
            now_ts = time.time()
            zkey = f"auth:user:{key}:fail_count"
            async with r.pipeline() as pipe:
                pipe.zadd(zkey, {f"{now_ts}:{_uuid.uuid4().hex[:8]}": now_ts})
                pipe.expire(zkey, _AUTH_USER_RATE_WINDOW + 60)
                await pipe.execute()
        finally:
            await r.aclose()
    except Exception:
        # Mirror to in-memory bucket so the limit still has some effect
        # while Redis is unreachable.
        now = time.time()
        _fallback_user_rate[key].append(now)


async def reset_auth_user_rate_limit(identifier: str) -> None:
    """Clear the per-username failure window on successful login."""
    key = _normalize_username(identifier)
    if not key:
        return
    try:
        from app.core.redis_client import get_async_redis

        r = get_async_redis(decode_responses=True)
        try:
            await r.delete(f"auth:user:{key}:fail_count")
        finally:
            await r.aclose()
    except Exception:
        pass
    _fallback_user_rate.pop(key, None)


# Verification attempts allowed against ONE mfa_pending token, across its whole
# (5-minute) life. See _register_mfa_attempt for why this exists.
_MFA_MAX_ATTEMPTS = 5


async def _count_mfa_attempt(whose: str, ttl: int) -> int:
    """Count one attempt at a code (or, for ``_check_own_proof``, a password); the number
    so far in the ``ttl`` seconds from the first one. 503 when it cannot be counted: see
    ``_register_mfa_attempt``.

    The key is made with its expiry in one step. Counted first and given one after, it
    stayed for good when the connection dropped in between, and with it the refusal: the
    key of an account's own changes is the same every time. One that is left without an
    expiry gets it here."""
    try:
        from app.core.redis_client import get_async_redis

        r = get_async_redis(decode_responses=True)
        try:
            key = f"auth:mfa:attempts:{whose}"
            async with r.pipeline(transaction=True) as pipe:
                pipe.set(key, 0, nx=True, ex=ttl)
                pipe.incr(key)
                pipe.ttl(key)
                _, count, left = await pipe.execute()
            if left < 0:
                await r.expire(key, ttl)
        finally:
            await r.aclose()
    except Exception:
        logger.error("Redis unavailable for MFA attempt accounting; failing closed")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication temporarily unavailable. Please retry shortly.",
        ) from None
    return int(count)


async def _forget_mfa_attempts(whose: str) -> None:
    """Start the count of ``_count_mfa_attempt`` again. When that fails it only goes on."""
    try:
        from app.core.redis_client import get_async_redis

        r = get_async_redis(decode_responses=True)
        try:
            await r.delete(f"auth:mfa:attempts:{whose}")
        finally:
            await r.aclose()
    except Exception:
        logger.warning("Redis unavailable; the attempts before a right one still count")


async def _register_mfa_attempt(mfa_jti: str, mfa_exp: int | float) -> None:
    """Count one code-verification attempt against this mfa_pending token.

    Raises 401 once the budget is spent, and spends the token so nothing else
    can be tried with it.

    ``/login/mfa`` used to blacklist the pending token BEFORE checking the
    code, which meant one mistyped digit permanently burned the challenge: the
    first attempt answered "Invalid MFA code", and every retry with the SAME
    token — which is exactly what the login page resubmits — hit the blacklist
    check and answered "Invalid or expired MFA token" no matter how correct the
    code was. The only escape was re-entering the password. The token is now
    spent on SUCCESS only; brute force is bounded here instead, per token
    rather than per token-presentation.

    Fails CLOSED. The ``is_token_blacklisted`` check that runs just before this
    is fail-closed too, so a Redis outage already 401s the request; letting the
    counter fail open would make a Redis DoS the way to get unlimited TOTP
    guesses.
    """
    ttl = int(mfa_exp - datetime.now(UTC).timestamp())
    if ttl <= 0:
        return  # token already expired; the JWT decode above will have caught it

    if await _count_mfa_attempt(mfa_jti, ttl) > _MFA_MAX_ATTEMPTS:
        # Budget spent — burn the token so the caller must re-authenticate
        # with the password rather than keep guessing.
        from app.core.token_blacklist import blacklist_token

        await blacklist_token(mfa_jti, int(mfa_exp))
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Too many incorrect MFA codes. Please log in again.",
        )


def _use_mfa_code(user: User, code: str) -> bool:
    """Whether ``code`` is a current TOTP of the account or one of its unused recovery
    codes. A right one is used up on the row, which the caller has locked and commits."""
    if not user.mfa_secret:
        return False
    # Single-use per timestep, so an observed code can't be replayed in a parallel login
    # within its ~90s window.
    code_valid, matched_step = verify_totp_single_use(
        decrypt_field(user.mfa_secret),
        code,
        getattr(user, "mfa_last_totp_step", None),
    )
    if code_valid:
        user.mfa_last_totp_step = matched_step
        return True

    # A recovery code is exactly 10 hex chars (see /mfa/setup), a TOTP 6 digits. The length
    # lets a wrong TOTP go BEFORE paying ~300ms of Argon2 for each stored hash.
    if not user.mfa_backup_codes or len(code) != 10:
        return False
    import json as _json

    try:
        stored_hashes = _json.loads(user.mfa_backup_codes)
        for i, hashed_code in enumerate(stored_hashes):
            if verify_password(code, hashed_code):
                # SECURITY: consume the backup code (one-time use)
                stored_hashes.pop(i)
                user.mfa_backup_codes = _json.dumps(stored_hashes)
                return True
    except (ValueError, TypeError):
        pass
    return False


# How long the attempts of ``_check_own_proof`` count together. Longer than a sign-in's five
# minutes: there each new round needs the password again, here a stolen session is enough.
_MFA_CHANGE_WINDOW_SECONDS = 3600
# Wrong passwords in the same time, together for all that ask for it. More than for a code,
# which nobody types from memory.
_OWN_PASSWORD_MAX_ATTEMPTS = 10
# From here on a wrong one is told how many are left, and what the last one does.
_ATTEMPTS_LEFT_SAID = 3


async def _check_own_proof(
    session: AsyncSession,
    request: Request,
    user: User,
    method: Literal["password", "mfa"],
    given: str,
    *,
    record: Callable[[], Awaitable[None]],
    refusal: HTTPException,
    right: Callable[[], bool] | None = None,
) -> None:
    """Return when ``given`` is the password, or a code, of the signed-in account, whose row
    the caller has locked. A wrong one is recorded and refused. ``right`` says whether it is
    one when the code is not of the account's MFA but of a setup that waits for it.

    A stolen session could guess here as fast as the general request limit lets it (E1017).
    The last wrong one allowed ends every session of the account, as ``/auth/logout-all``
    does. When the right one was refused as well, for an hour, whoever had the session could
    keep the owner from changing the password, which is what ends that session.

    The count has a key of its own, which only a session of the account reaches: the count
    of failed sign-ins is by name, and with that one anybody who knows the name could keep
    its owner out. It starts again with a right one, and whenever the sessions end, by
    whatever ends them: whoever was guessing has none then.
    """
    limit = _OWN_PASSWORD_MAX_ATTEMPTS if method == "password" else _MFA_MAX_ATTEMPTS
    whose = f"{'password' if method == 'password' else 'change'}:{user.id}:{user.token_version}"
    count = await _count_mfa_attempt(whose, _MFA_CHANGE_WINDOW_SECONDS)
    # Past the limit, ending the sessions failed the last time. The right one is not taken
    # then either, or whoever guesses could go on until it is.
    if count <= limit and (
        right()
        if right is not None
        else verify_password(given, user.hashed_password)
        if method == "password"
        else _use_mfa_code(user, given)
    ):
        await _forget_mfa_attempts(whose)
        return
    if count >= limit:
        await _end_every_session(session, user)
    # Also when nothing changed: it gives back the row's lock, which the security event of
    # a record would wait for (``login_mfa``).
    await session.commit()
    await record()
    left = limit - count
    if left > _ATTEMPTS_LEFT_SAID:
        raise refusal
    if left > 0:
        raise HTTPException(
            status_code=refusal.status_code,
            detail=f"{str(refusal.detail).removesuffix('.')}. {left} "
            f"{'attempt' if left == 1 else 'attempts'} left. After that your account is "
            "signed out on every device, and its API keys are revoked.",
        )
    what = "passwords" if method == "password" else "codes"
    await _audit_auth_event(
        action="sessions_ended",
        request=request,
        user=user,
        method=f"wrong_{what}",
        changes={"wrong_attempts": count},
    )
    raise HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=f"Too many wrong {what}. Your account is signed out on every device now, and "
        "its API keys are revoked. Sign in again.",
    )


# An account without a password here has no code either before its first setup. What is left
# as a proof is the sign-in at its provider, if that was within this time.
_RECENT_SIGN_IN = timedelta(minutes=10)


# How long a setup of MFA waits for its first code. Without an end, one that was never
# finished could be finished by whoever has a session, any time later (E1083).
_MFA_SETUP_TTL = timedelta(minutes=15)


def _drop_mfa_setup(user: User) -> None:
    """Forget a setup of MFA that still waits for its first code."""
    user.mfa_pending_secret = None
    user.mfa_pending_backup_codes = None


async def _require_recent_sign_in(session: AsyncSession, request: Request, user: User) -> None:
    """Refuse a session whose sign-in is older than ``_RECENT_SIGN_IN``.

    By the session's row: a refresh keeps the time of its sign-in, and a token's own time is
    that of the last refresh.
    """
    from app.models import UserSession

    signed_in = await session.scalar(
        select(UserSession.created_at).where(
            UserSession.user_id == user.id,
            UserSession.access_jti == getattr(request.state, "session_jti", None),
        )
    )
    if signed_in is None or signed_in <= datetime.now(UTC) - _RECENT_SIGN_IN:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account has no password here. To set up MFA, sign out, sign in "
            "again and start the setup within 10 minutes.",
        )


async def _confirm_mfa_change(
    user: User,
    *,
    request: Request,
    session: AsyncSession,
    password: str | None,
    code: str | None,
    wrong_password: HTTPException,
    record: Callable[[str], Awaitable[None]] | None = None,
) -> None:
    """Let whoever is signed in change the account's MFA only with a second proof.

    That is the password. An account that signs in only through SSO has none here, so it
    could neither move to a new phone nor switch MFA off (E954): it gives a current TOTP
    or an unused recovery code, used up as in a sign-in. An account with a password cannot
    choose the code instead: whoever stole the phone and a session would need no more.

    An administrator without a password confirms the reset of somebody else's MFA the
    same way (E1007).

    The attempts are counted per account, not per session: a refresh makes a new one. A
    right one starts the count again: an administrator may have several to confirm.
    A wrong password or code is recorded, as a wrong current password is: whoever tries
    is signed in as the account and may not be its owner. ``record`` does that for the MFA
    of somebody else, whom the attempt was aimed at.
    """

    async def refused(method: str) -> None:
        if record is not None:
            await record(method)
            return
        await _audit_auth_event(
            action="mfa_change", request=request, user=user, status_="failure", method=method
        )

    if _has_local_password(user):
        if not password:
            raise wrong_password
        await _check_own_proof(
            session,
            request,
            user,
            "password",
            password,
            record=lambda: refused("password"),
            refusal=wrong_password,
        )
        return
    if not code or not user.mfa_enabled or not user.mfa_secret:
        raise HTTPException(
            status_code=wrong_password.status_code,
            detail="This account has no password here. Confirm with a current code from your "
            "authenticator app or an unused recovery code.",
        )
    await _check_own_proof(
        session,
        request,
        user,
        "mfa",
        code,
        record=lambda: refused("mfa"),
        refusal=HTTPException(status_code=wrong_password.status_code, detail="Invalid MFA code"),
    )


# ═══════════════════════════════════════════════════════════════════════
# Security audit trail (best-effort, decoupled from the auth transaction)
# ═══════════════════════════════════════════════════════════════════════
# The live brute-force / lockout protections (the per-IP and per-username
# Redis windows above, plus the User.locked_until counter) are intentionally
# NOT changed here. These helpers only populate the PERSISTENT forensic trail
# that the Security Audit page reads (FailedLoginRecord / AuditLogRecord) —
# which had no producer at the auth layer, so those views were always empty
# even though protection worked. Each write runs on its OWN short-lived
# session so a forensic-write failure can never break login, and the record
# survives even if the auth transaction itself rolls back.


def _client_ip(request: Request) -> str:
    """The client IP for the auth forensic trail.

    ``request.client.host``, never the ``X-Forwarded-For`` header. This is the
    same rule ``modules/voip/provisioning_auth.py`` and
    ``endpoints/agent_downloads.py`` already document: uvicorn's
    ProxyHeadersMiddleware has ALREADY resolved XFF against the operator's
    ``FORWARDED_ALLOW_IPS`` allowlist by the time we see ``request.client``, so
    that value is trustworthy and the raw header is not.

    This file used to define ``_client_ip`` TWICE. The second definition (below
    _client_user_agent) read the header directly, and being later in the module
    it silently won for all four call sites -- including the two above it, which
    were written for the peer-only helper and read as if they still used it.
    So every FailedLoginRecord and every auth AuditLogRecord stored whatever IP
    the caller put in a header. On the Security Audit page that is a forensic
    trail an attacker writes: brute-force from one host while attributing every
    attempt to a different address per request, and the page shows a spread of
    innocent IPs and nothing about the real one.

    Every other audit record takes it from the same function (E655).
    """
    return client_address(request)


async def refuse_blocked_address(session: AsyncSession, request: Request) -> None:
    """Refuse a sign-in attempt from a blocked address, as the rate limit does.

    The rule, and whom it spares, is on ``PersistentSecurityAuditService.is_sign_in_refused``.
    Blocks were only ever listed: a blocked address went on guessing. The attempt is not
    recorded as another failure, so a block ends when it says it does.

    The API server applies a trusted proxy's ``X-Forwarded-For`` before this. So without
    one the address is that of whoever connected, which can be the proxy itself.
    """
    from app.services.security_audit import PersistentSecurityAuditService

    address = _client_ip(request)
    if await PersistentSecurityAuditService.is_sign_in_refused(
        session, address, client_named="x-forwarded-for" in request.headers
    ):
        logger.info("Sign-in attempt refused: the address %s is blocked", address)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again later.",
        )


def _count_wrong_password(user: User) -> bool:
    """Count a wrong password for the account; True when this one locked it.

    A lock that has run out starts a new count. The counter stayed at its limit, so
    after the first lock every single typo locked the account for another 30 minutes.
    A lock that is still running stays as it is.
    """
    if user.locked_until and user.locked_until <= datetime.now(UTC):
        user.locked_until = None
        user.failed_login_attempts = 0
    user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts < 5 or user.locked_until:
        return False
    user.locked_until = datetime.now(UTC) + timedelta(minutes=30)
    return True


async def _record_refused_password(
    session: AsyncSession, request: Request, user: User, identifier: str, *, right: bool
) -> None:
    """Record a refused sign-in to an account that exists, and count it as a wrong password.

    A right one is refused when the account waits for activation or is disabled, or its
    organization is deleted or deactivated. It counts like a wrong one in every way: a block
    of the address, a limit or a lock that came only after wrong ones told which it was. The
    lock ends when the account or its organization is switched on; only the log tells.
    """
    if right:
        logger.info(
            "Login attempt on %s: user_id=%s",
            "inactive account" if not user.is_active else "retired organization",
            user.id,
        )
    locked_now = _count_wrong_password(user)
    await session.commit()
    await _audit_failed_login(
        identifier=identifier, request=request, user=user, locked_now=locked_now
    )
    await record_auth_user_failure(identifier)


async def _lookup_login_identity(session: AsyncSession, identifier: str) -> User | None:
    """Resolve a login identifier to at most one user, deterministically.

    Both login endpoints matched ``or_(email == x, username == x)`` and then
    called ``scalar_one_or_none()``. That call RAISES MultipleResultsFound the
    moment two rows come back, and two rows is a reachable state: username
    uniqueness is checked against other USERNAMES only, never against emails,
    so a username may legitimately equal a different user's email address.

    The consequence landed entirely on the innocent party. Once user B holds
    the username ``alice@example.com``, Alice logging in with her own email
    matches both rows and gets a 500 -- not a wrong-password error she could
    act on, and not something she can fix, since the collision is on someone
    else's record. Her account is simply unusable via email from then on.

    So: the exact EMAIL match always wins. An email address is the identity a
    user is issued and cannot change unilaterally; a username is a nickname.
    A username-only match is still honoured when no email matches, which is
    what makes username login work at all.

    An email address is compared without case: nobody types theirs as an
    administrator once did. The address as typed still comes first, for accounts
    stored earlier that differ only in case.
    """
    same_email = func.lower(User.email) == identifier.lower()
    result = await session.execute(
        select(User)
        .where(
            or_(same_email, User.username == identifier),
            User.deleted_at.is_(None),
        )
        # Email match first, then oldest — so repeated logins always land on the
        # same account even if several usernames somehow collide.
        .order_by((User.email == identifier).desc(), same_email.desc(), User.created_at.asc())
        .limit(2)
    )
    users = list(result.scalars().all())
    if len(users) > 1:
        logger.warning(
            "Login identifier resolves to %d accounts; preferring the email match. "
            "A username is shadowing an email address, or two addresses differ only in case.",
            len(users),
        )
    return users[0] if users else None


def refuse_another_address_as_username(username: str, email: str) -> None:
    """A new username that looks like an email address has to be the account's own.

    A sign-in takes either in one field, so an account named after an address that had no
    account yet kept its owner out: an administrator got "already registered" for them,
    and their registration answered OK and made nothing (E959). The answer is the same for
    an address with an account, so it does not tell which addresses have one.
    """
    if "@" in username and username.lower() != email.lower():
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A username with an @ can only be the account's own email address.",
        )


# What the security pages count. Nothing wrote these: both pages read the
# security events, and only an automatic brute-force block ever created one, so
# they showed 0 logins on an install with hundreds (lab, 2026-12-10).
_AUTH_SECURITY_EVENTS: dict[tuple[str, str], tuple[str, str, int]] = {
    # (audit action, status) -> (event type, severity, risk score)
    ("login", "success"): ("login_success", "info", 0),
    ("logout", "success"): ("logout", "info", 0),
    ("password_change", "success"): ("password_change", "low", 10),
    ("password_change", "failure"): ("password_change", "medium", 40),
    ("password_reset", "success"): ("password_reset", "medium", 30),
    ("mfa_enable", "success"): ("mfa_enabled", "info", 0),
    ("mfa_disable", "success"): ("mfa_disabled", "medium", 40),
    ("mfa_change", "failure"): ("mfa_failed", "medium", 40),
    ("logout_all", "success"): ("session_revoked", "info", 0),
    ("session_revoke", "success"): ("session_revoked", "info", 0),
    # After too many wrong passwords or codes: not the owner's own wish, as the two above.
    ("sessions_ended", "success"): ("session_revoked", "high", 70),
}


async def _record_security_event(
    s: AsyncSession,
    *,
    event_type: str,
    severity: str,
    risk_score: int,
    request: Request,
    user: User,
    success: bool,
    outcome: str,
    details: dict[str, Any] | None = None,
) -> None:
    """Add a security event to the caller's audit session (best-effort).

    In its own savepoint, so a failure here never costs the audit log row or the
    failed-login record written in the same session.
    """
    from app.services.security_audit import PersistentSecurityAuditService

    try:
        async with s.begin_nested():
            await PersistentSecurityAuditService.create_security_event(
                s,
                event_type=event_type,
                category="authentication",
                severity=severity,
                user_id=user.id,
                user_email=getattr(user, "email", None),
                ip_address=_client_ip(request),
                user_agent=request.headers.get("user-agent"),
                success=success,
                outcome=outcome,
                risk_score=risk_score,
                details=details,
                source="auth",
                organization_id=getattr(user, "organization_id", None),
            )
    except Exception:
        logger.debug("auth security event write skipped", exc_info=True)


async def _audit_failed_login(
    *,
    identifier: str,
    request: Request,
    reason: str = "invalid_credentials",
    user: User | None = None,
    locked_now: bool = False,
    context: dict[str, Any] | None = None,
) -> None:
    """Persist a FailedLoginRecord for the security audit trail (best-effort).

    When the identifier is a real account, its organization also sees the
    attempt as a ``login_failed`` security event, and ``account_locked`` when
    this attempt locked the account.
    """
    try:
        from app.db.session import audit_session_factory
        from app.services.security_audit import PersistentSecurityAuditService

        async with audit_session_factory() as s:
            await PersistentSecurityAuditService.record_failed_login(
                s,
                username=(identifier or "")[:255],
                ip_address=_client_ip(request),
                user_agent=request.headers.get("user-agent"),
                reason=reason,
                request_metadata=context,
            )
            if user is not None:
                await _record_security_event(
                    s,
                    event_type="login_failed",
                    severity="low",
                    risk_score=20,
                    request=request,
                    user=user,
                    success=False,
                    outcome=reason,
                )
                if locked_now:
                    await _record_security_event(
                        s,
                        event_type="account_locked",
                        severity="medium",
                        risk_score=60,
                        request=request,
                        user=user,
                        success=False,
                        outcome="locked",
                        details={"failed_attempts": user.failed_login_attempts},
                    )
            await s.commit()
    except Exception:
        logger.debug("failed-login forensic write skipped", exc_info=True)


#: How long an auth audit write may wait for any lock (Postgres ``lock_timeout``).
_AUTH_AUDIT_LOCK_TIMEOUT = "10s"


async def _audit_auth_event(
    *,
    action: str,
    request: Request,
    user: User | None = None,
    status_: str = "success",
    method: str = "password",
    changes: dict[str, Any] | None = None,
) -> None:
    """Persist an AuditLogRecord for an auth event (login/logout/password change).

    Best-effort: a write failure is logged at debug and swallowed so it can
    never affect the user-facing auth response. Call it after the commit: its
    security event waits for the lock on the user's row.
    """
    try:
        from app.db.session import audit_session_factory
        from app.services.audit import AuditService

        async with audit_session_factory() as s:
            # Bound every lock wait of this best-effort write. A caller still
            # holding a lock it needs (the row its security event points at)
            # would otherwise leave it waiting for good while it holds the audit
            # chain's advisory lock, and every audited request queues behind it.
            await s.execute(text(f"SET LOCAL lock_timeout = '{_AUTH_AUDIT_LOCK_TIMEOUT}'"))
            # Route through AuditService.log so auth events join the SAME
            # tamper-evident HMAC hash-chain that every other audit_logs row
            # uses (pg_advisory_xact_lock-serialized); a plain insert here
            # would leave unchained rows in an otherwise-complete chain.
            await AuditService(s).log(
                action=action,
                resource_type="auth_session",
                resource_id=user.id if user else None,
                actor_id=user.id if user else None,
                actor_email=getattr(user, "email", None) if user else None,
                organization_id=getattr(user, "organization_id", None) if user else None,
                ip_address=_client_ip(request),
                user_agent=request.headers.get("user-agent"),
                request_path=request.url.path,
                changes=changes,
                status=status_,
                tags=["auth", method],
            )
            mapped = _AUTH_SECURITY_EVENTS.get((action, status_))
            if mapped is not None and user is not None:
                event_type, severity, risk_score = mapped
                await _record_security_event(
                    s,
                    event_type=event_type,
                    severity=severity,
                    risk_score=risk_score,
                    request=request,
                    user=user,
                    success=status_ == "success",
                    outcome=status_,
                    details={"method": method},
                )
            await s.commit()
    except Exception as exc:
        # A lost security record is worth more than a debug line.
        logger.warning("auth-event audit write skipped (%s)", type(exc).__name__)
        logger.debug("auth-event audit write skipped", exc_info=True)


# ═══════════════════════════════════════════════════════════════════════
# Per-device session helpers
# ═══════════════════════════════════════════════════════════════════════
# Sessions are tracked in the ``user_sessions`` table keyed on the
# refresh-token JTI. The auth dependency uses ``access_jti`` for the
# common fast-path; refresh rotation updates the row in place.
#
# Design notes:
#   - ``_create_*_with_jti`` mint a token AND return its decoded jti so
#     the caller can persist it without re-decoding (security.py is out
#     of edit scope so we extract from the freshly-encoded token).
#   - ``_upsert_session`` records a new device session (on login) or
#     rotates an existing one (on refresh).
#   - ``_revoke_session_by_access_jti`` flips ``revoked_at``; the auth
#     dep then rejects further requests with 401 (no token_version bump,
#     so the user's OTHER devices stay signed in).


def _decode_jti(token: str) -> str | None:
    """Pull the ``jti`` claim out of a JWT without verifying signature
    (the token was just minted in-process so signature checks are
    redundant — we only need the claim for DB bookkeeping)."""
    try:
        import jwt as _jwt

        claims = _jwt.decode(token, options={"verify_signature": False})
        jti = claims.get("jti")
        return str(jti) if jti else None
    except Exception:
        return None


def _create_access_with_jti(
    *,
    subject: str,
    extra_claims: dict[str, Any] | None,
    token_version: int,
) -> tuple[str, str | None]:
    """Mint an access token and return ``(token, jti)``."""
    tok = create_access_token(
        subject=subject,
        extra_claims=extra_claims,
        token_version=token_version,
    )
    return tok, _decode_jti(tok)


def _refresh_token_ttl(remember_me: bool) -> timedelta:
    """Refresh-token (and refresh/CSRF cookie) lifetime.

    ``remember_me`` opts into the longer window so the session survives longer
    before re-authentication is required. Only the EXPIRY changes — revocation
    (token_version bump on password-change/logout-all; per-device
    ``UserSession.revoked_at``) is unaffected.
    """
    days = (
        settings.REMEMBER_ME_REFRESH_TOKEN_EXPIRE_DAYS
        if remember_me
        else settings.REFRESH_TOKEN_EXPIRE_DAYS
    )
    return timedelta(days=days)


def _create_refresh_with_jti(
    *,
    subject: str,
    token_version: int,
    remember_me: bool = False,
) -> tuple[str, str | None]:
    """Mint a refresh token and return ``(token, jti)``.

    ``remember_me`` extends the refresh window AND stamps an ``rmb`` claim so
    the long session is preserved across rotations — ``/auth/refresh`` reads it
    back and re-applies the extended window (without the claim the session would
    silently shrink to the default window on the first token rotation).
    """
    tok = create_refresh_token(
        subject=subject,
        token_version=token_version,
        expires_delta=_refresh_token_ttl(remember_me),
        extra_claims={"rmb": True} if remember_me else None,
    )
    return tok, _decode_jti(tok)


def _client_user_agent(request: Request) -> str | None:
    ua = request.headers.get("user-agent")
    if not ua:
        return None
    return ua[:512]  # cap so a hostile UA can't bloat the row


async def _upsert_session(
    session: AsyncSession,
    *,
    user_id: UUID,
    refresh_jti: str | None,
    access_jti: str | None,
    request: Request,
    previous_refresh_jti: str | None = None,
    remember_me: bool = False,
) -> None:
    """Create-or-update the session row for this device.

    On a fresh login ``previous_refresh_jti`` is ``None`` and we always
    insert a new row. On a refresh-token rotation pass the OLD jti and
    we update that row in place — preserving the device identity across
    rotations without leaving an orphan row behind.

    ``expires_at`` is stamped with the expiry of the refresh token we are
    binding to the row. Nothing used to write it, so every row carried NULL:
    the session reaper's ``expires_at < now`` half compared against NULL and
    matched nothing, and ``/logout`` had no way to learn when the device's
    refresh token dies. Both now key off this column, so it has to be written
    on every path that (re)issues a refresh_jti — hence ``remember_me``, which
    selects the same window ``_create_refresh_with_jti`` used for the token.

    Bookkeeping failures are swallowed: if the DB write fails for any
    reason we still let the user in. Revocation is enforced by checking
    ``revoked_at`` on the way back IN, so a missing row simply behaves
    like the legacy "no-session-table" code path.
    """
    if not refresh_jti:
        return

    from app.models import UserSession

    try:
        now = datetime.now(UTC)
        expires_at = now + _refresh_token_ttl(remember_me)
        row: UserSession | None = None
        if previous_refresh_jti:
            res = await session.execute(
                select(UserSession).where(UserSession.refresh_jti == previous_refresh_jti)
            )
            row = res.scalar_one_or_none()

        if row is None:
            # ``created_at`` is the time of the sign-in. A refresh whose row is gone knows
            # only that it was before, and must not pass for one: it gave a session of any
            # age a recent sign-in (``_require_recent_sign_in``).
            signed_in = now if previous_refresh_jti is None else now - _RECENT_SIGN_IN
            row = UserSession(
                user_id=user_id,
                refresh_jti=refresh_jti,
                access_jti=access_jti,
                user_agent=_client_user_agent(request),
                ip_address=_client_ip(request)[:45],
                created_at=signed_in,
                last_used_at=now,
                expires_at=expires_at,
                is_revoked=False,
            )
            session.add(row)
        else:
            row.refresh_jti = refresh_jti
            row.access_jti = access_jti
            row.last_used_at = now
            # Rotation mints a NEW refresh token, so the row's death date moves
            # with it. Leaving the old value would make the reaper delete a row
            # whose refresh token is still live — which silently un-revokes it,
            # because both revocation checks treat a missing row as not-revoked.
            row.expires_at = expires_at
            # Update fingerprint in case the user moved networks; this
            # is informational, not an auth gate.
            row.user_agent = _client_user_agent(request) or row.user_agent
            row.ip_address = _client_ip(request)[:45] or row.ip_address
    except Exception:
        # Bookkeeping must never break login.
        logger.exception("Session upsert failed (continuing without record)")


async def _end_listed_sessions(session: AsyncSession, user_id: UUID) -> None:
    """Mark the account's sessions revoked, in the transaction that ended them.

    The bumped ``token_version`` already ended them; without this the session list went
    on showing every one of them as active, as it once did after an administrator's change.
    """
    from app.api.v1.endpoints.users import _end_listed_sessions as end_listed_sessions

    await end_listed_sessions(session, user_id)


async def _end_every_session(session: AsyncSession, user: User) -> None:
    """Sign the account out everywhere, its API keys included, in the caller's transaction.

    The bumped ``token_version`` ends every access and refresh token there is. A setup of
    MFA that one of these sessions began ends with it.
    """
    from app.models.api_keys import revoke_user_api_keys

    user.token_version = (getattr(user, "token_version", 0) or 0) + 1
    _drop_mfa_setup(user)
    await revoke_user_api_keys(session, user.id)
    await _end_listed_sessions(session, user.id)


async def _session_is_revoked_for_access_jti(session: AsyncSession, access_jti: str) -> bool:
    """Return True if the session bound to this access-jti has been revoked.

    Thin delegate to the shared ``app.core.session_revocation`` helper so the
    auth router and the shared REST dependency (AUTH-001) use ONE
    implementation. Missing rows are treated as NOT-revoked (legacy compat)."""
    from app.core.session_revocation import is_session_revoked_for_access_jti

    return await is_session_revoked_for_access_jti(session, access_jti)


async def _revoke_session_by_access_jti(
    session: AsyncSession, access_jti: str
) -> "UserSession | None":
    """Flip ``revoked_at`` for the session that owns this access-jti.

    Returns the row (already flipped) so the caller can also act on the
    refresh_jti / expires_at bound to it — ``/logout`` needs both to blacklist
    this device's refresh token, and the refresh cookie is not visible there
    (see the note in ``logout``). Returns None when no row exists.
    """
    from app.models import UserSession

    res = await session.execute(select(UserSession).where(UserSession.access_jti == access_jti))
    row = res.scalar_one_or_none()
    if row is None:
        return None
    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        row.is_revoked = True
    return row


async def _revoke_session_by_refresh_jti(session: AsyncSession, refresh_jti: str) -> bool:
    """Flip ``revoked_at`` for the session that owns this refresh-jti."""
    from app.models import UserSession

    res = await session.execute(select(UserSession).where(UserSession.refresh_jti == refresh_jti))
    row = res.scalar_one_or_none()
    if row is None:
        return False
    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        row.is_revoked = True
    return True


async def _get_authenticated_user(
    request: Request,
    token: Annotated[str | None, Depends(oauth2_scheme)] = None,
    session: AsyncSession = Depends(get_session),
) -> User:
    """
    Internal dependency to get the current authenticated user (raw User model).

    Used only within auth.py endpoints (login, refresh, MFA, etc.) where the
    full RBAC CurrentUser wrapper is not needed.  For all other endpoints, use
    ``get_current_user`` from ``app.core.dependencies`` which returns a
    ``CurrentUser`` wrapper with permission helpers.

    Supports both Bearer header and httpOnly cookie authentication.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )

    # Fall back to httpOnly cookie if no Bearer token
    if not token:
        from app.core.cookies import ACCESS_COOKIE

        token = request.cookies.get(ACCESS_COOKIE)
    if not token:
        raise credentials_exception

    payload = await verify_token(token, token_type="access")
    if payload is None:
        raise credentials_exception

    # A narrowed token must not authenticate the auth router either. See the
    # long note in app/core/dependencies.py: the stream-scoped camera token is
    # designed to travel in a URL query string, so it reaches access logs,
    # browser history and Referer headers. The WebSocket already refused any
    # scope; the shared REST path and this one did not.
    if payload.get("scope"):
        raise credentials_exception

    user_id = payload.get("sub")
    if user_id is None:
        raise credentials_exception

    try:
        user_uuid = UUID(user_id)
    except ValueError:
        raise credentials_exception

    result = await session.execute(
        select(User).where(User.id == user_uuid, User.deleted_at.is_(None))
    )
    user = result.scalar_one_or_none()

    if user is None:
        raise credentials_exception

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )

    # A deleted or deactivated organization signs its members out. Same 401 as
    # any other dead credential, so the answer says nothing about the org.
    if not await organization_admits(session, user):
        raise credentials_exception

    current_tv = getattr(user, "token_version", 0) or 0
    if payload.get("tv", 0) != current_tv:
        raise credentials_exception

    # SECURITY: the access-token JTI
    # must map to a Session row that is NOT revoked. Rows missing
    # entirely are treated as legacy / pre-migration tokens and allowed;
    # only an explicitly-revoked row blocks the request. This lets
    # /auth/logout invalidate THIS device without touching every other
    # browser the user has open.
    access_jti = payload.get("jti")
    if access_jti and await _session_is_revoked_for_access_jti(session, str(access_jti)):
        raise credentials_exception

    return user


async def _get_active_user(
    current_user: Annotated[User, Depends(_get_authenticated_user)],
) -> User:
    """Internal dependency to get current active user (raw User model).

    Only used within auth.py.  Other endpoints should use
    ``get_current_active_user`` from ``app.core.dependencies``.
    """
    if not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive user",
        )
    return current_user


async def _get_security_mutation_user(
    request: Request,
    current_user: Annotated[User, Depends(_get_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    token: Annotated[str | None, Depends(oauth2_scheme)] = None,
) -> User:
    """Serialize credential changes before touching keys or verifying passwords.

    Authentication may have become stale while another transaction owns the
    account. Refresh the identity under its row lock, then recheck the original
    credential. Keep this lock until the endpoint commits or rolls back.
    """
    authenticated_state = (
        current_user.token_version,
        current_user.hashed_password,
        current_user.role,
        current_user.organization_id,
    )
    result = await session.execute(
        select(User)
        .where(User.id == current_user.id)
        # Not against rows that only refer to the account: the token is checked below, and
        # while Valkey is slow a sign-in's security event waited here with the audit chain.
        .with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    )
    user = result.scalar_one_or_none()
    if (
        user is None
        or not user.is_active
        or user.deleted_at is not None
        or authenticated_state
        != (user.token_version, user.hashed_password, user.role, user.organization_id)
    ):
        raise HTTPException(
            status_code=401, detail="Authentication changed; retry with current credentials"
        )

    if not token:
        from app.core.cookies import ACCESS_COOKIE

        token = request.cookies.get(ACCESS_COOKIE)
    # verify_token defaults to the access-token contract.
    payload = await verify_token(token) if token else None
    if (
        payload is None
        or payload.get("scope")
        or payload.get("sub") != str(user.id)
        or payload.get("tv", 0) != user.token_version
    ):
        raise HTTPException(status_code=401, detail="Session was revoked or expired")
    jti = payload.get("jti")
    if jti and await _session_is_revoked_for_access_jti(session, str(jti)):
        raise HTTPException(status_code=401, detail="Session was revoked")
    request.state.session_jti = jti  # which session it is, for ``_require_recent_sign_in``
    if type(user.token_version) is not int or not 0 <= user.token_version < 2**31 - 1:
        raise HTTPException(
            status_code=409, detail="Account revocation counter cannot be advanced safely"
        )
    return user


@router.post("/token", response_model=TokenResponse)
async def login_for_access_token(
    request: Request,
    response: Response,
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    OAuth2 compatible token endpoint.

    Returns access and refresh tokens for valid credentials.
    """
    # SECURITY: enforce auth-specific rate limit (5/min per IP).
    # Pass the request path so the helper fails CLOSED on /auth/* when
    # Redis is down (instead of silently allowing credential stuffing).
    await check_auth_rate_limit(
        request.client.host if request.client else "unknown",
        path=request.url.path,
    )

    await refuse_blocked_address(session, request)

    # Accept email or username (industry standard for self-hosted platforms)
    identifier = form_data.username  # OAuth2 spec calls this field "username"

    # SECURITY: per-username
    # sliding window on TOP of the per-IP limit. An attacker behind a
    # botnet of N IPs would otherwise get N × 5 attempts/min against one
    # account. The 401 message is intentionally identical to the "wrong
    # password" branch so this is not an account-existence oracle.
    if await check_auth_user_rate_limit(identifier):
        _dummy_verify(form_data.password)
        auth_events_total.labels(event_type="login", status="failure").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=WRONG_LOGIN,
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = await _lookup_login_identity(session, identifier)

    # SECURITY: if the user does not exist, burn the same CPU
    # time as a real Argon2id verify() so attackers cannot enumerate valid
    # accounts via response-timing measurements.  The error message MUST
    # be identical to the "wrong password" branch below.
    if user is None:
        _dummy_verify(form_data.password)
        await _audit_failed_login(identifier=identifier, request=request)
        await record_auth_user_failure(identifier)
        auth_events_total.labels(event_type="login", status="failure").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=WRONG_LOGIN,
            headers={"WWW-Authenticate": "Bearer"},
        )

    # SECURITY: check lockout BEFORE password verification to avoid Argon2 DoS.
    # Also normalize timing with a dummy verify so the locked-out branch is
    # indistinguishable from the non-existent-user branch.
    # Only an account that may sign in is told of its lock: of any other one it would tell a
    # stranger that it exists.
    if (
        user.locked_until
        and user.locked_until > datetime.now(UTC)
        and user.is_active
        and await organization_admits(session, user)
    ):
        _dummy_verify(form_data.password)
        await _audit_failed_login(identifier=identifier, request=request)
        await record_auth_user_failure(identifier)
        auth_events_total.labels(event_type="login", status="locked").inc()
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account is temporarily locked due to too many failed attempts. Try again later.",
        )

    password_right = verify_password(form_data.password, user.hashed_password)
    if not password_right or not user.is_active or not await organization_admits(session, user):
        # SECURITY: one answer for all of them (see WRONG_LOGIN).
        await _record_refused_password(session, request, user, identifier, right=password_right)
        auth_events_total.labels(event_type="login", status="failure").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=WRONG_LOGIN,
            headers={"WWW-Authenticate": "Bearer"},
        )

    # SECURITY: the OAuth2 password grant spec has no native
    # representation for MFA challenges, and legitimate OAuth2 clients
    # would happily treat any bearer token we returned here as a fully
    # authenticated session.  If the user has MFA enabled, refuse to mint
    # a token via this endpoint entirely — they must use /auth/login and
    # /auth/login/mfa instead.  This runs AFTER password verification so
    # the dummy-hash timing normalization on the failure branches above is
    # still effective for account enumeration resistance.
    if user.mfa_enabled and user.mfa_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "MFA is enabled for this account. The OAuth2 /auth/token "
                "endpoint cannot complete an MFA challenge. Use /auth/login "
                "and /auth/login/mfa instead, or authenticate with an API key."
            ),
        )

    # Update last login
    user.last_login = datetime.now(UTC)
    user.failed_login_attempts = 0
    await session.commit()

    # SECURITY: clear the per-username rate-limit window now that this
    # identifier has been successfully authenticated.
    await reset_auth_user_rate_limit(identifier)

    await _audit_auth_event(action="login", request=request, user=user, method="oauth2")

    tv = getattr(user, "token_version", 0) or 0
    access_token, access_jti = _create_access_with_jti(
        subject=str(user.id),
        extra_claims={
            "role": user.role,
            "org_id": str(user.organization_id) if user.organization_id else None,
        },
        token_version=tv,
    )
    refresh_token, refresh_jti = _create_refresh_with_jti(subject=str(user.id), token_version=tv)

    # Record this session so /logout can revoke just this device
    # (instead of bumping token_version and killing every browser).
    await _upsert_session(
        session,
        user_id=user.id,
        refresh_jti=refresh_jti,
        access_jti=access_jti,
        request=request,
    )
    await session.commit()

    # Set httpOnly cookies for browser clients
    from app.core.cookies import set_auth_cookies

    set_auth_cookies(response, access_token, refresh_token)

    auth_events_total.labels(event_type="login", status="success").inc()
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


# Two 200 shapes, and both have to be declared: a response_model is a whitelist
# that FastAPI VALIDATES the return value against, so while this route said
# BrowserAuthResponse alone, the MFA branch below -- which returns
# {"require_mfa": True, "mfa_token": ...} and none of that model's required
# expires_in -- raised ResponseValidationError and answered 500. Every
# MFA-enabled user was locked out of the browser login, and no test saw it
# because they all call login() directly, which never runs the response model.
@router.post("/login", response_model=BrowserAuthResponse | MfaChallengeResponse)
async def login(
    request: Request,
    response: Response,
    login_data: LoginRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    JSON login endpoint.

    Alternative to OAuth2 form-based login.
    Returns ``require_mfa: true`` + a short-lived ``mfa_token`` when the user
    has two-factor authentication enabled.
    """
    # SECURITY: enforce auth-specific rate limit (5/min per IP).
    # Fail-closed on /auth/* if Redis is down (see Fix 4).
    await check_auth_rate_limit(
        request.client.host if request.client else "unknown",
        path=request.url.path,
    )

    await refuse_blocked_address(session, request)

    # Accept email or username in the 'login' field
    identifier = login_data.login
    # "Remember me" opt-in — extends the refresh window for this session.
    remember_me = bool(getattr(login_data, "remember_me", False))

    # SECURITY: per-username
    # sliding window. Same generic 401 as wrong-password to avoid
    # enumeration via 429 oracle.
    if await check_auth_user_rate_limit(identifier):
        _dummy_verify(login_data.password)
        auth_events_total.labels(event_type="login", status="failure").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=WRONG_LOGIN,
        )

    user = await _lookup_login_identity(session, identifier)

    # SECURITY: timing-safe failure when user does not exist.
    # Run Argon2id against a dummy hash so the response time matches the
    # "user exists with wrong password" path.  Error message is identical.
    if user is None:
        _dummy_verify(login_data.password)
        await _audit_failed_login(identifier=identifier, request=request)
        await record_auth_user_failure(identifier)
        auth_events_total.labels(event_type="login", status="failure").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=WRONG_LOGIN,
        )

    # SECURITY: check lockout BEFORE password verification to avoid Argon2 DoS.
    # Dummy-verify on the locked-out branch to normalize timing.
    # Only an account that may sign in is told of its lock: of any other one it would tell a
    # stranger that it exists.
    if (
        user.locked_until
        and user.locked_until > datetime.now(UTC)
        and user.is_active
        and await organization_admits(session, user)
    ):
        _dummy_verify(login_data.password)
        await _audit_failed_login(identifier=identifier, request=request)
        await record_auth_user_failure(identifier)
        auth_events_total.labels(event_type="login", status="locked").inc()
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account is temporarily locked due to too many failed attempts. Try again later.",
        )

    password_right = verify_password(login_data.password, user.hashed_password)
    if not password_right or not user.is_active or not await organization_admits(session, user):
        # SECURITY: one answer for all of them (see WRONG_LOGIN).
        await _record_refused_password(session, request, user, identifier, right=password_right)
        auth_events_total.labels(event_type="login", status="failure").inc()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=WRONG_LOGIN,
        )

    # Check if MFA is required
    if user.mfa_enabled and user.mfa_secret:
        # SECURITY: embed the current token_version in the
        # mfa_pending token so that a password change / logout-all /
        # admin-forced revocation between initial /login and /login/mfa
        # invalidates the pending challenge.
        mfa_tv = getattr(user, "token_version", 0) or 0
        mfa_token = create_access_token(
            subject=str(user.id),
            expires_delta=timedelta(minutes=5),
            # Carry the remember-me choice through the MFA challenge so the
            # final tokens issued by /login/mfa honour it.
            extra_claims={"type": "mfa_pending", "aud": "freesdn-mfa", "rmb": remember_me},
            token_version=mfa_tv,
        )
        auth_events_total.labels(event_type="login", status="mfa_required").inc()
        return MfaChallengeResponse(require_mfa=True, mfa_token=mfa_token)

    # Update last login
    user.last_login = datetime.now(UTC)
    user.failed_login_attempts = 0
    await session.commit()

    # SECURITY: clear the per-username rate-limit window on success.
    await reset_auth_user_rate_limit(identifier)

    await _audit_auth_event(action="login", request=request, user=user)

    tv = getattr(user, "token_version", 0) or 0
    access_token, access_jti = _create_access_with_jti(
        subject=str(user.id),
        extra_claims={
            "role": user.role,
            "org_id": str(user.organization_id) if user.organization_id else None,
        },
        token_version=tv,
    )
    refresh_token, refresh_jti = _create_refresh_with_jti(
        subject=str(user.id), token_version=tv, remember_me=remember_me
    )

    await _upsert_session(
        session,
        user_id=user.id,
        refresh_jti=refresh_jti,
        access_jti=access_jti,
        request=request,
        remember_me=remember_me,
    )
    await session.commit()

    # Set httpOnly cookies for browser clients
    from app.core.cookies import set_auth_cookies

    set_auth_cookies(
        response,
        access_token,
        refresh_token,
        refresh_max_age=int(_refresh_token_ttl(remember_me).total_seconds()),
    )

    auth_events_total.labels(event_type="login", status="success").inc()
    # SECURITY: return a slim response that carries NO raw
    # bearer tokens. The access + refresh tokens are delivered exclusively via
    # httpOnly cookies set above — leaking them in the JSON body would expose
    # them to JavaScript (XSS exfiltration).
    return BrowserAuthResponse(expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60)


@router.post("/refresh", response_model=BrowserAuthResponse)
async def refresh_token(
    request: Request,
    response: Response,
    refresh_data: RefreshTokenRequest | None = None,
    session: AsyncSession = Depends(get_session),
) -> Any:
    """
    Refresh access token using refresh token.

    Accepts refresh token from JSON body OR httpOnly cookie.
    """
    # Get refresh token from body or cookie
    from app.core.cookies import REFRESH_COOKIE

    raw_refresh = (refresh_data.refresh_token if refresh_data else None) or request.cookies.get(
        REFRESH_COOKIE
    )
    if not raw_refresh:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No refresh token provided",
        )

    payload = await verify_token(raw_refresh, token_type="refresh")
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )

    # Atomically consume the old refresh token (rotation). R6: use a
    # Durable unique claim instead of a plain blacklist write so two concurrent
    # requests presenting the SAME refresh token can't both pass and both mint
    # a fresh pair (which would orphan a per-device session row and defeat
    # targeted revocation). Exactly one caller wins the claim; the loser 401s.
    from app.core.token_blacklist import claim_token_jti

    old_jti = payload.get("jti")
    old_exp = payload.get("exp")
    if old_jti and old_exp:
        claimed = await claim_token_jti(old_jti, old_exp)
        if not claimed:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token has already been used",
            )

    user_id = payload.get("sub")
    result = await session.execute(
        select(User).where(User.id == UUID(user_id), User.deleted_at.is_(None))
    )
    user = result.scalar_one_or_none()

    if user is None or not user.is_active or not await organization_admits(session, user):
        # SECURITY: do not leak whether the sub-id references
        # a real user (or whether its organization is still live); use the
        # same generic error as other refresh failures.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )

    # SECURITY: reject refresh tokens minted before a password change / logout-all
    tv = getattr(user, "token_version", 0) or 0
    if payload.get("tv", 0) != tv:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked",
        )

    # SECURITY: if the session bound to this
    # refresh-jti has been individually revoked, refuse to rotate.
    if old_jti:
        from app.models import UserSession

        res = await session.execute(
            select(UserSession.revoked_at, UserSession.is_revoked).where(
                UserSession.refresh_jti == str(old_jti)
            )
        )
        sess_row = res.first()
        if sess_row is not None and (sess_row[0] is not None or bool(sess_row[1])):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session has been revoked",
            )

    access_token, access_jti = _create_access_with_jti(
        subject=str(user.id),
        extra_claims={
            "role": user.role,
            "org_id": str(user.organization_id) if user.organization_id else None,
        },
        token_version=tv,
    )
    # Preserve the "remember me" window across rotation: the incoming refresh
    # token carries the rmb claim, so the rotated token keeps the long session
    # instead of silently shrinking to the default window.
    remember_me = bool(payload.get("rmb", False))
    new_refresh_token, new_refresh_jti = _create_refresh_with_jti(
        subject=str(user.id), token_version=tv, remember_me=remember_me
    )

    # Rotate the session row in place so we keep one row per device
    # across the lifetime of the user's sign-in.
    await _upsert_session(
        session,
        user_id=user.id,
        refresh_jti=new_refresh_jti,
        access_jti=access_jti,
        request=request,
        previous_refresh_jti=str(old_jti) if old_jti else None,
        remember_me=remember_me,
    )
    await session.commit()

    # Set httpOnly cookies for browser clients
    from app.core.cookies import set_auth_cookies

    set_auth_cookies(
        response,
        access_token,
        new_refresh_token,
        refresh_max_age=int(_refresh_token_ttl(remember_me).total_seconds()),
    )

    # SECURITY: slim response — no raw tokens in JSON body.
    return BrowserAuthResponse(expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60)


async def _enrich_user_response(session: AsyncSession, user: User) -> OwnUserResponse:
    """Build the user's own reply with real permissions derived from the user's role.

    NOTE: role
    information flows from ``user.role`` (the DB-loaded value), NOT from
    any ``role`` claim embedded in the JWT. The JWT ``role`` claim exists
    only as a hint for clients displaying UI; the DB value is the sole
    source of truth for permission decisions. Any future endpoint reading
    ``token_claims["role"]`` for authz is a bug — read ``current_user.role``
    instead.
    """
    from app.core.dependencies import DEFAULT_ROLE_PERMISSIONS, CurrentUser
    from app.core.site_access import own_site_levels
    from app.models.core import UserSiteAccess

    role_str = user.role.value if hasattr(user.role, "value") else str(user.role)
    permissions = DEFAULT_ROLE_PERMISSIONS.get(role_str, [])
    is_superuser = role_str == "super_admin"
    is_org_admin = role_str in ("org_admin", "admin", "super_admin")

    granted = await session.execute(
        select(UserSiteAccess.site_id, UserSiteAccess.access_level).where(
            UserSiteAccess.user_id == user.id
        )
    )
    levels = dict(granted.tuples().all())
    principal = CurrentUser(
        user, permissions, accessible_site_ids=set(levels), site_access_levels=levels
    )
    # Not from the user itself: its ``site_access`` is the rows, not the levels.
    fields = UserResponse.model_validate(user).model_dump()
    fields.update(
        permissions=permissions,
        is_superuser=is_superuser,
        is_org_admin=is_org_admin,
        site_access=own_site_levels(principal),
        # The rule ``_confirm_mfa_change`` asks by, so that the page asks for what it takes.
        has_local_password=_has_local_password(user),
    )
    return OwnUserResponse.model_validate(fields)


@router.get("/me", response_model=OwnUserResponse)
async def get_current_user_info(
    current_user: Annotated[User, Depends(_get_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Get current authenticated user information."""
    return await _enrich_user_response(session, current_user)


@router.post("/password")
async def change_password(
    request: Request,
    password_data: PasswordChangeRequest,
    current_user: Annotated[User, Depends(_get_security_mutation_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Change current user's password."""
    if not _has_local_password(current_user):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This account has no password here. It signs in through your "
            "organization's sign-in service, and its password is changed there.",
        )
    # A wrong one is audited once the account's row lock (taken by
    # _get_security_mutation_user) is given up. The audit writes through its own connection,
    # and its security event's foreign key to this user waits for that lock: the request
    # waited on itself while the audit held the chain's advisory lock, and every audited
    # request on the instance, logins included, queued behind it (fsdn-lab, 2026-12-10, one
    # wrong current password).
    await _check_own_proof(
        session,
        request,
        current_user,
        "password",
        password_data.current_password,
        record=lambda: _audit_auth_event(
            action="password_change", request=request, user=current_user, status_="failure"
        ),
        refusal=HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        ),
    )

    # Validate new password strength
    is_valid, errors = validate_password_strength(password_data.new_password)
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Password too weak: {'; '.join(errors)}",
        )

    current_user.hashed_password = get_password_hash(password_data.new_password)
    # SECURITY: invalidate all existing sessions after password change
    current_user.token_version = (getattr(current_user, "token_version", 0) or 0) + 1
    _drop_mfa_setup(current_user)
    # SECURITY: invalidate API keys too so they can't outlive the bump
    from app.models.api_keys import revoke_user_api_keys

    await revoke_user_api_keys(session, current_user.id)
    await _end_listed_sessions(session, current_user.id)
    await session.commit()

    await _audit_auth_event(action="password_change", request=request, user=current_user)
    return {
        "message": (
            "Password updated successfully. You are signed out on every device, this one "
            "included, and your API keys are revoked."
        )
    }


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    current_user: Annotated[User, Depends(_get_active_user)],
    token: Annotated[str | None, Depends(oauth2_scheme)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    Per-device logout.

    Blacklists the current access token AND flips ``revoked_at`` on the
    Session row bound to this device. The user's OTHER devices stay
    signed in. To kill every session for the user (the old behaviour),
    call ``POST /auth/logout-all`` instead.
    """
    from app.core.token_blacklist import blacklist_token

    if not token:
        from app.core.cookies import ACCESS_COOKIE

        token = request.cookies.get(ACCESS_COOKIE)

    payload = await decode_token(token) if token else None
    access_jti = payload.get("jti") if payload else None
    if payload:
        exp = payload.get("exp")
        if access_jti and exp:
            await blacklist_token(access_jti, exp)

    # Also blacklist the refresh-token JTI so /auth/refresh cannot mint new
    # access tokens for this device.
    #
    # This used to read the refresh token out of ``request.cookies`` — which
    # never worked. ``set_auth_cookies`` scopes the refresh cookie to
    # Path=/api/v1/auth/refresh (cookies.py), and RFC 6265 path-matching sends
    # such a cookie only to that path, never to /api/v1/auth/logout. So the
    # cookie was always absent here and the blacklist write never happened for
    # any browser or any correct HTTP client. The narrow path is a real control
    # and stays; instead we take the refresh jti from the session row, which
    # logout CAN reach (it holds the access jti).
    #
    # Without this, the only thing stopping a stolen refresh token after logout
    # was the ``revoked_at`` flip _revoke_session_by_access_jti performs — one
    # DB row, and _upsert_session swallows its own failures by design, so
    # sessions with no row existed and logged out into a still-usable refresh
    # token.
    row = await _revoke_session_by_access_jti(session, str(access_jti)) if access_jti else None
    if row is not None and row.refresh_jti:
        # ``expires_at`` is the refresh token's own expiry (stamped by
        # _upsert_session), which is exactly the TTL blacklist_token wants.
        # Rows written before that column was populated fall back to the
        # longest window a refresh token can have, so the entry outlives any
        # token the row could be holding.
        refresh_exp = row.expires_at or (
            datetime.now(UTC) + timedelta(days=settings.REMEMBER_ME_REFRESH_TOKEN_EXPIRE_DAYS)
        )
        await blacklist_token(row.refresh_jti, refresh_exp)

    # Non-browser clients may still present the refresh cookie explicitly;
    # honour it so a caller that has no session row (bookkeeping failure, or a
    # token minted before the session table existed) still gets its refresh
    # token blacklisted.
    from app.core.cookies import REFRESH_COOKIE

    refresh_cookie_val = request.cookies.get(REFRESH_COOKIE)
    if refresh_cookie_val:
        rpayload = await decode_token(refresh_cookie_val)
        if rpayload:
            r_jti = rpayload.get("jti")
            r_exp = rpayload.get("exp")
            if r_jti and r_exp:
                await blacklist_token(r_jti, r_exp)
            if r_jti:
                await _revoke_session_by_refresh_jti(session, str(r_jti))

    await session.commit()

    # Clear httpOnly cookies on THIS device only
    from app.core.cookies import clear_auth_cookies

    clear_auth_cookies(response)

    await _audit_auth_event(action="logout", request=request, user=current_user)
    return {"message": "Successfully logged out"}


@router.post("/logout-all")
async def logout_all(
    response: Response,
    current_user: Annotated[User, Depends(_get_security_mutation_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """
    Global logout — invalidate every session for this user.

    Bumps ``token_version`` (so every existing access/refresh token
    becomes invalid) AND flips ``revoked_at`` on every Session row.
    Also revokes API keys, matching the prior /logout semantics.
    """
    await _end_every_session(session, current_user)
    await session.commit()

    from app.core.cookies import clear_auth_cookies

    clear_auth_cookies(response)

    await _audit_auth_event(
        action="logout_all", request=request, user=current_user, method="session"
    )
    return {"message": "All sessions have been revoked"}


# ─── Session management ──────────────────────────────────────────────


@router.get("/sessions")
async def list_sessions(
    current_user: Annotated[User, Depends(_get_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> Any:
    """List the current user's active sessions for a "manage sessions"
    UI. Returns metadata only — never the raw refresh token / JTI.

    "Active" is now enforced, not just claimed. This selected every
    ``user_sessions`` row the user had ever produced, with no bound: a session
    from six months ago whose refresh token died in week two came back looking
    exactly like the laptop the user is holding, and the only deleter of those
    rows (``cleanup_orphan_sessions``) had no beat entry, so nothing ever
    trimmed them. 135 rows for the fleet on the dev DB, none prunable.

    A row is listed only while the refresh token bound to it could still be
    presented:

    * ``expires_at`` is that token's own expiry, stamped by ``_upsert_session``;
      once it is past, both tokens on the row are dead.
    * Rows written before that column was populated carry NULL. ``last_used_at``
      is re-stamped on every refresh, so ``last activity + the longest refresh
      window`` is an upper bound on when their token dies. ``created_at`` is the
      floor for rows that were never refreshed (NULL ``last_used_at``).

    Revoked rows that are still inside that window ARE listed, and carry
    ``is_revoked``/``revoked_at`` so the UI can show "signed out on this
    device" — they are also exactly the rows whose existence is what keeps a
    revoked refresh token rejected (``session_revocation`` treats a MISSING row
    as not-revoked), so hiding them would hide the enforcement.
    """
    from app.models import UserSession

    now = datetime.now(UTC)
    # Same bound the reaper uses; REMEMBER_ME is the longer of the two windows.
    legacy_floor = now - timedelta(
        days=max(
            settings.REFRESH_TOKEN_EXPIRE_DAYS,
            settings.REMEMBER_ME_REFRESH_TOKEN_EXPIRE_DAYS,
        )
    )
    last_seen = func.coalesce(UserSession.last_used_at, UserSession.created_at)
    still_usable = or_(
        UserSession.expires_at.isnot(None) & (UserSession.expires_at > now),
        UserSession.expires_at.is_(None) & (last_seen > legacy_floor),
    )

    res = await session.execute(
        select(UserSession)
        .where(UserSession.user_id == current_user.id, still_usable)
        .order_by(UserSession.created_at.desc())
        # Bounded because nothing else bounds it: a user who logs in from a
        # script mints a row per login, and every one of them is inside the
        # window above for the next two to four weeks.
        .limit(limit)
    )
    rows = res.scalars().all()
    return {
        "sessions": [
            {
                "id": str(row.id),
                "user_agent": row.user_agent,
                "ip_address": row.ip_address,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "last_seen_at": (row.last_used_at.isoformat() if row.last_used_at else None),
                "revoked_at": (row.revoked_at.isoformat() if row.revoked_at else None),
                "is_revoked": row.revoked_at is not None or bool(row.is_revoked),
            }
            for row in rows
        ]
    }


@router.delete("/sessions/{session_id}")
async def revoke_session(
    session_id: UUID,
    current_user: Annotated[User, Depends(_get_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """Revoke a specific session for the current user.

    Tenant scoping: the row's ``user_id`` MUST match ``current_user``;
    otherwise return 404 (not 403, to avoid leaking that the id exists).
    """
    from app.models import UserSession

    res = await session.execute(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == current_user.id,
        )
    )
    row = res.scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found",
        )

    if row.revoked_at is None:
        row.revoked_at = datetime.now(UTC)
        row.is_revoked = True
        await session.commit()
        await _audit_auth_event(
            action="session_revoke",
            request=request,
            user=current_user,
            method="session",
            changes={"session_id": str(row.id)},
        )

    return {"message": "Session revoked"}


# ==========================================================================
# Registration
# ==========================================================================


async def _announce_registration(session: AsyncSession, user: User) -> None:
    """Tell the administrators who can activate the account, best effort.

    Nothing did, so a person waited until an administrator happened to open the user list.
    An administrator has one unread notice at most: anybody can register, many times over.
    """
    from app.core.tenancy import tenant_filter
    from app.models.notification import InAppNotification
    from app.services.notification import NotificationCategory, NotificationService

    kind = "account_registered"
    unread = select(InAppNotification.id).where(
        InAppNotification.user_id == User.id,
        InAppNotification.data["kind"].astext == kind,
        InAppNotification.read.is_(False),
        InAppNotification.dismissed.is_(False),
    )
    administrators = await session.scalars(
        select(User.id).where(
            User.is_active.is_(True),
            User.deleted_at.is_(None),
            or_(
                User.role == "super_admin",
                and_(User.role == "org_admin", tenant_filter(User, user)),
            ),
            ~unread.exists(),
        )
    )
    for administrator in administrators.all():
        try:
            async with session.begin_nested():
                await NotificationService(session).create_in_app(
                    user_id=administrator,
                    title="A registered account waits for activation",
                    body="Somebody registered an account. It cannot sign in until an "
                    "administrator activates it on the Users page.",
                    category=NotificationCategory.USER,
                    action_url="/users",
                    data={"kind": kind},
                    commit=False,
                )
        except Exception as exc:
            logger.warning("Registration notice not written (%s)", type(exc).__name__)


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(
    request: Request,
    data: RegisterRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    Self-registration endpoint.

    Creates a new user with the VIEWER role, not active yet: a viewer without site
    grants reads every site of the organization, so an administrator activates the
    account first. The administrators have a notice. The answer here says so to everybody,
    because a sign-in until then is refused like a wrong password.
    Registration can be disabled via the ``ALLOW_REGISTRATION`` env-var / setting.
    """
    # SECURITY: enforce auth-specific rate limit (5/min per IP).
    # Pass the path so Redis-down fails closed on /auth/*.
    await check_auth_rate_limit(
        request.client.host if request.client else "unknown",
        path=request.url.path,
    )

    if not settings.ALLOW_REGISTRATION:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Registration is currently disabled",
        )

    # do NOT reveal whether the email already exists. A
    # distinct 409 here is an unauthenticated enumeration oracle. Since register
    # returns only a generic message (no auto-login token), we can return the
    # SAME generic response for an existing email WITHOUT creating a user — new
    # and duplicate are then indistinguishable to the caller.
    _GENERIC_REGISTER_OK = {
        "message": (
            "If the information provided is valid, your account has been created. "
            "An administrator has to activate it before you can sign in."
        )
    }

    # With one organization there is no question which one the account is for; without
    # one it signed in and saw nothing at all. With several, an administrator assigns it.
    # One that is switched off is no choice: it counted, so an install with one organization
    # in use left every account without one (E960).
    # The seat limit is checked before the duplicate lookup, so it answers everybody alike.
    organizations = (
        await session.scalars(
            select(Organization.id)
            .where(Organization.deleted_at.is_(None), Organization.is_active.is_(True))
            .limit(2)
        )
    ).all()
    organization_id = organizations[0] if len(organizations) == 1 else None
    if organization_id is not None:
        from app.services.organization import OrganizationService

        await OrganizationService(session)._check_quota(organization_id, "users")

    # Before the lookup: hashing takes long enough to tell a free address from a taken one.
    is_valid, errors = validate_password_strength(data.password)
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Password too weak: {'; '.join(errors)}",
        )
    hashed_password = get_password_hash(data.password)

    # Cross-field: an existing USERNAME equal to this email would make the
    # resulting login identifier ambiguous for both accounts. Returns the same
    # generic response as a duplicate email, so this adds no enumeration
    # signal -- the caller cannot tell the two cases apart.
    existing = await session.execute(
        select(User.id).where(
            or_(func.lower(User.email) == data.email.lower(), User.username == data.email.lower()),
            User.deleted_at.is_(None),
        )
    )
    if existing.first() is not None:
        return _GENERIC_REGISTER_OK

    # Check username uniqueness
    target_username = data.email.split("@")[0]
    existing_username = await session.execute(
        select(User.id).where(
            or_(User.username == target_username, User.email == target_username),
            User.deleted_at.is_(None),
        )
    )
    # One shorter than a username may be gets the suffix too, as at a first sign-in through
    # SSO: it could not be saved again on the Users page (E1049).
    if existing_username.first() is not None or len(target_username) < 3:
        # Append random suffix to avoid collision
        import secrets as _sec

        target_username = f"{target_username}_{_sec.token_hex(3)}"

    full_name = f"{data.first_name} {data.last_name}".strip() or None

    user = User(
        email=data.email.lower(),
        username=target_username,
        full_name=full_name,
        hashed_password=hashed_password,
        role="viewer",
        organization_id=organization_id,
        is_active=False,
    )
    session.add(user)
    try:
        await session.flush()
        await _announce_registration(session, user)
        await session.commit()
    except IntegrityError:
        await session.rollback()
        # same generic response on the race (don't leak existence).
        return _GENERIC_REGISTER_OK

    return _GENERIC_REGISTER_OK


# ==========================================================================
# Password Reset
# ==========================================================================


def _has_local_password(user: User) -> bool:
    """False for an account that signs in only through SSO.

    JIT-provisioned SSO accounts are stored with a ``!``-prefixed sentinel
    (``!SSO_MANAGED``) instead of a hash; no hash format starts with ``!``.
    Email reset must not give such an account a local password: that would add
    a sign-in path around the identity provider's MFA and conditional access,
    and one that keeps working after the IdP disables the user. The vault
    export authority refuses the same fallback.
    """
    return not str(user.hashed_password or "").startswith("!")


@router.post("/password/reset-request")
async def request_password_reset(
    data: PasswordResetRequestSchema,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    Request a password-reset link.

    Always returns 200 with the same reply, whether the email exists or not
    (prevents account enumeration). The reset link is mailed through the
    organization's email provider and never returned in the reply.

    Rate limited: 5 reset requests per IP per hour, and 3 per email per hour.
    This prevents email-bombing attacks against specific users.
    """
    # SECURITY: enforce auth-specific rate limit (5/min per IP) as defence-in-depth.
    # Pass the path so Redis-down fails closed on /auth/*.
    client_ip = request.client.host if request.client else "unknown"
    await check_auth_rate_limit(client_ip, path=request.url.path)

    # Additional Redis-based per-IP and per-email rate limiting
    email_key = data.email.lower()
    try:
        from app.core.redis_client import get_async_redis

        r = get_async_redis(decode_responses=True)
        now_ts = time.time()
        window_start = now_ts - 3600  # 1 hour window

        async with r.pipeline() as pipe:
            # Per-IP: 5 resets/hour
            ip_key = f"auth:pw_reset_ip:{client_ip}"
            pipe.zremrangebyscore(ip_key, "-inf", window_start)
            pipe.zcard(ip_key)
            pipe.zadd(ip_key, {str(now_ts): now_ts})
            pipe.expire(ip_key, 3700)
            # Per-email: 3 resets/hour
            em_key = f"auth:pw_reset_email:{email_key}"
            pipe.zremrangebyscore(em_key, "-inf", window_start)
            pipe.zcard(em_key)
            pipe.zadd(em_key, {str(now_ts): now_ts})
            pipe.expire(em_key, 3700)
            results = await pipe.execute()
        await r.aclose()

        ip_count = results[1]
        email_count = results[5]
        if ip_count >= 5 or email_count >= 3:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many password reset requests. Please try again later.",
                headers={"Retry-After": "3600"},
            )
    except HTTPException:
        raise
    except Exception:
        pass  # Redis unavailable — fail open (don't block legitimate resets)

    # the existing-user branch does extra work (token mint + DB
    # provider lookup + email send) that a non-existent email skips, leaking
    # account existence via response timing. Flatten it with a fixed latency
    # floor applied to BOTH branches before returning.
    _reset_floor_start = time.monotonic()
    _RESET_LATENCY_FLOOR_S = 0.5

    # Without case, the address as typed first (see _lookup_login_identity).
    result = await session.execute(
        select(User)
        .where(func.lower(User.email) == email_key, User.deleted_at.is_(None))
        .order_by((User.email == data.email).desc(), User.created_at.asc())
        .limit(1)
    )
    user = result.scalar_one_or_none()

    response: dict[str, Any] = {"message": "If the email exists, a reset link has been sent"}

    if user and not _has_local_password(user):
        # Same answer and latency floor as an unknown email: no enumeration.
        logger.info(
            "Password reset requested for an SSO-only account; no link issued",
            extra={"user_id": str(user.id)},
        )
        user = None

    if user:
        # SECURITY: embed the user's current token_version so that
        # any out-of-band credential rotation (password change, logout-all,
        # prior reset) between link issuance and redemption invalidates this
        # token. The /password/reset endpoint re-verifies the tv claim.
        reset_token = create_access_token(
            subject=str(user.id),
            expires_delta=timedelta(hours=1),
            token_version=getattr(user, "token_version", 0) or 0,
            extra_claims={"type": "password_reset"},
        )
        # log user_id, not email, so the log stream isn't a free
        # email enumeration oracle for anyone with log read access.
        logger.info("Password reset token generated", extra={"user_id": str(user.id)})

        # The link goes to the account's mailbox only, never into the reply: a
        # reply reaches whoever asked, who need not own the account (gate S1).
        frontend_url = getattr(settings, "FRONTEND_URL", None) or (
            settings.CORS_ORIGINS[0] if settings.CORS_ORIGINS else "http://localhost:3000"
        )
        reset_url = f"{frontend_url}/reset-password?token={reset_token}"

        email_sent = False
        try:
            from app.services.notification import NotificationChannel, NotificationService

            notification_svc = NotificationService(db=session)
            providers = await notification_svc.list_providers(
                organization_id=user.organization_id,
                channel=NotificationChannel.EMAIL.value,
                enabled_only=True,
            )
            if providers:
                # A new NotificationService holds no providers, and send() uses
                # only the ones loaded into it: without this load every reset
                # answered "No provider configured for channel: email", nothing
                # was mailed, and the log said it was (lab, 2026-12-10).
                await notification_svc.load_providers_from_db(organization_id=user.organization_id)
                delivery = await notification_svc.send(
                    channel=NotificationChannel.EMAIL,
                    recipient=user.email,
                    title="FreeSDN Password Reset",
                    body=f"Use the following link to reset your password: {reset_url}\n\nThis link expires in 1 hour.",
                    body_html=(
                        f"<p>You requested a password reset for your FreeSDN account.</p>"
                        f'<p><a href="{reset_url}">Click here to reset your password</a></p>'
                        f"<p>This link expires in 1 hour. If you did not request this, you can safely ignore this email.</p>"
                    ),
                    organization_id=user.organization_id,
                )
                # Believe the delivery, not the attempt: send() reports a
                # refused or failed delivery in its result, it does not raise.
                email_sent = bool(delivery.success)
                if email_sent:
                    logger.info(
                        "Password reset email sent",
                        extra={"user_id": str(user.id)},
                    )
                else:
                    logger.warning(
                        "Password reset email not delivered: %s",
                        delivery.final_error,
                        extra={"user_id": str(user.id)},
                    )
            else:
                # Self-hosted installs frequently have no email provider. Make
                # this loud server-side instead of silently swallowing the reset.
                logger.warning(
                    "Password reset requested but NO enabled email provider is "
                    "configured for the organization; the reset link cannot be "
                    "delivered. Configure an email notification provider and request "
                    "the link again; an administrator cannot set another user's password.",
                    extra={"user_id": str(user.id)},
                )
        except Exception:
            logger.warning(
                "Failed to send password reset email",
                extra={"user_id": str(user.id)},
                exc_info=True,
            )

        if not email_sent:
            logger.info(
                "Password reset link not delivered; the password is unchanged",
                extra={"user_id": str(user.id)},
            )

    # pad to the latency floor so existing vs non-existing emails
    # return in indistinguishable time; the reply is the same either way.
    _elapsed = time.monotonic() - _reset_floor_start
    if _elapsed < _RESET_LATENCY_FLOOR_S:
        await asyncio.sleep(_RESET_LATENCY_FLOOR_S - _elapsed)

    return response


@router.post("/password/reset")
async def reset_password(
    data: PasswordResetConfirmSchema,
    session: Annotated[AsyncSession, Depends(get_session)],
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """Consume a password-reset token and set a new password."""
    payload = await decode_token(data.token)
    if payload is None or payload.get("type") != "password_reset":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired reset token",
        )

    from app.core.token_blacklist import claim_token_jti

    reset_jti = payload.get("jti")
    reset_exp = payload.get("exp")

    # A committed unique claim serializes consumption across all processes.
    if not reset_jti or not reset_exp or not await claim_token_jti(reset_jti, reset_exp):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired reset token",
        )

    user_id = payload.get("sub")
    # SECURITY: SELECT FOR UPDATE to prevent concurrent password resets
    result = await session.execute(
        select(User).where(User.id == UUID(user_id), User.deleted_at.is_(None)).with_for_update()
    )
    user = result.scalar_one_or_none()
    if (
        user is None
        or int(reset_exp) <= datetime.now(UTC).timestamp()
        # A link minted before this check existed must not create a local
        # password for an SSO-only account either.
        or not _has_local_password(user)
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired reset token",
        )

    # SECURITY: verify the reset token's tv claim matches the
    # user's current token_version. This ensures that if the user already
    # rotated their credentials via a different path (password change,
    # logout-all, a previously redeemed reset, etc.), the stale reset link
    # from before that rotation is rejected.
    token_tv = int(payload.get("tv", 0) or 0)
    user_tv = int(getattr(user, "token_version", 0) or 0)
    if token_tv != user_tv:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Reset token is no longer valid. Request a new reset link.",
        )

    # Refuse invalid or exhausted database counters before changing credentials.
    if type(user.token_version) is not int or not 0 <= user.token_version < 2**31 - 1:
        raise HTTPException(
            status_code=409, detail="Account revocation counter cannot be advanced safely"
        )

    # Validate new password strength
    is_valid, errors = validate_password_strength(data.new_password)
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Password too weak: {'; '.join(errors)}",
        )

    user.hashed_password = get_password_hash(data.new_password)
    user.failed_login_attempts = 0
    user.locked_until = None
    # SECURITY: invalidate ALL existing sessions — attacker's stolen tokens die instantly
    user.token_version = user_tv + 1
    _drop_mfa_setup(user)
    # SECURITY: also revoke API keys so they die with the bump
    from app.models.api_keys import revoke_user_api_keys

    await revoke_user_api_keys(session, user.id)
    await _end_listed_sessions(session, user.id)
    await session.commit()
    await _audit_auth_event(
        action="password_reset", request=request, user=user, method="reset_link"
    )

    return {
        "message": "Password has been reset successfully. All existing sessions have been revoked."
    }


# ==========================================================================
# MFA (TOTP)
# ==========================================================================


@router.post("/mfa/setup", response_model=MfaSetupResponse)
async def mfa_setup(
    current_user: Annotated[User, Depends(_get_security_mutation_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    data: MfaSetupRequest | None = None,
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """
    Begin MFA enrolment — returns a TOTP secret + provisioning URI.

    The new secret is staged in ``mfa_pending_secret`` and only promoted to
    the live ``mfa_secret`` when the user confirms with a valid code via
    ``POST /auth/mfa/enable`` — so an abandoned re-enrolment never clobbers a
    working authenticator.

    The request body must carry the account password. An account without one
    (it signs in through SSO) confirms with a code when it has MFA, and starts
    its first setup soon after a sign-in (``_require_recent_sign_in``).
    Without this, anyone holding a live access token for the victim could
    silently rebind the second factor to a device they control, or give an
    account without MFA one that its owner cannot get past: a password reset
    does not remove it (E1083).
    """
    # Mirrors the gate on /mfa/disable.
    if not current_user.mfa_enabled and not _has_local_password(current_user):
        await _require_recent_sign_in(session, request, current_user)
    else:
        await _confirm_mfa_change(
            current_user,
            request=request,
            session=session,
            password=data.password if data else None,
            code=data.code if data else None,
            wrong_password=HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Password confirmation is required to re-enroll MFA."
                if current_user.mfa_enabled
                else "Password confirmation is required to set up MFA.",
            ),
        )

    try:
        import pyotp
    except ImportError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="MFA is not available (pyotp package not installed)",
        )

    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=current_user.email, issuer_name="FreeSDN")

    # Generate backup codes
    import secrets as _secrets

    # token_hex(5) = 10 hex chars (~40 bits/code), up from 8 chars (~32 bits).
    # The length-gate in _use_mfa_code must match (== 10).
    backup_codes = [_secrets.token_hex(5).upper() for _ in range(10)]

    # SECURITY: persist hashed backup codes so they survive TOTP device loss.
    # Stage BOTH secret and codes in the pending columns — the live
    # mfa_secret/mfa_backup_codes are untouched until enable confirms.
    import json as _json

    from app.core.security import get_password_hash as _hash

    hashed_codes = [_hash(code) for code in backup_codes]
    current_user.mfa_pending_secret = encrypt_field(secret)
    current_user.mfa_pending_backup_codes = _json.dumps(hashed_codes)
    await session.commit()

    return MfaSetupResponse(secret=secret, uri=uri, backup_codes=backup_codes)


@router.post("/mfa/enable")
async def mfa_enable(
    data: MfaEnableRequest,
    current_user: Annotated[User, Depends(_get_security_mutation_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """Confirm MFA enrolment by verifying a TOTP code."""
    # The code is the only proof asked for here; the other one was given at /mfa/setup.
    # Without a time limit and a count of the wrong ones, a stolen session could guess the
    # code of a setup it did not begin, and lock the owner out with it (E1083).
    pending_secret = current_user.mfa_pending_secret
    if not pending_secret:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Call /auth/mfa/setup first",
        )
    # The secret was encrypted when the setup began, which is its time.
    begun = field_encrypted_at(pending_secret)
    if begun is None or begun <= datetime.now(UTC) - _MFA_SETUP_TTL:
        _drop_mfa_setup(current_user)
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This MFA setup has expired. Start it again.",
        )

    try:
        import pyotp  # noqa: F401  (presence check; verify_totp_single_use uses pyotp)
    except ImportError:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="MFA is not available (pyotp package not installed)",
        )

    def of_the_setup() -> bool:
        # Single-use per timestep, matching the login path, so an enrolment
        # code cannot be replayed within its ~90s window. The stored step is one of the
        # live secret: compared with the first code of a new one, it refused a right code
        # whenever the old phone had confirmed in the same half minute.
        code_valid, matched_step = verify_totp_single_use(
            decrypt_field(pending_secret), data.code, None
        )
        if code_valid:
            current_user.mfa_last_totp_step = matched_step
        return code_valid

    await _check_own_proof(
        session,
        request,
        current_user,
        "mfa",
        data.code,
        record=lambda: _audit_auth_event(
            action="mfa_change",
            request=request,
            user=current_user,
            status_="failure",
            method="mfa",
        ),
        refusal=HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid MFA code"),
        right=of_the_setup,
    )

    # Promote the confirmed pending secret/codes to live, then clear staging.
    current_user.mfa_secret = pending_secret
    current_user.mfa_backup_codes = current_user.mfa_pending_backup_codes
    _drop_mfa_setup(current_user)

    current_user.mfa_enabled = True
    # bump token_version on enrolment so any access/refresh token
    # minted during the pre-MFA window is invalidated — parity with
    # /mfa/disable and the service-layer confirm_mfa. This forces the caller to
    # re-login right after enabling MFA (expected, same as a password change).
    current_user.token_version = (getattr(current_user, "token_version", 0) or 0) + 1
    await _end_listed_sessions(session, current_user.id)
    await session.commit()
    await _audit_auth_event(action="mfa_enable", request=request, user=current_user, method="mfa")

    return {"message": "MFA enabled successfully"}


@router.post("/mfa/disable")
async def mfa_disable(
    data: MfaDisableRequest,
    current_user: Annotated[User, Depends(_get_security_mutation_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
    request: Request = None,  # type: ignore[assignment]
) -> Any:
    """Disable MFA (requires the password, or a code for an account without one)."""
    await _confirm_mfa_change(
        current_user,
        request=request,
        session=session,
        password=data.password,
        code=data.code,
        wrong_password=HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Incorrect password",
        ),
    )

    current_user.mfa_enabled = False
    current_user.mfa_secret = None
    _drop_mfa_setup(current_user)
    # NOTE: when MFA
    # is disabled, the user's security posture has changed. Bump
    # token_version so any tokens issued while MFA was ON are forced to
    # re-authenticate. Without this, an attacker who stole an active
    # access token from the victim could keep using it AFTER the user
    # voluntarily lowered their account's security floor by disabling MFA.
    current_user.mfa_backup_codes = None
    current_user.token_version = (getattr(current_user, "token_version", 0) or 0) + 1
    await _end_listed_sessions(session, current_user.id)
    await session.commit()
    await _audit_auth_event(
        action="mfa_disable",
        request=request,
        user=current_user,
        method="password" if _has_local_password(current_user) else "mfa",
    )

    return {"message": "MFA disabled successfully"}


@router.post("/login/mfa", response_model=BrowserAuthResponse)
async def login_mfa(
    request: Request,
    response: Response,
    data: MfaLoginRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """
    Complete login when MFA is required.

    The ``mfa_token`` is a short-lived JWT issued during the initial login
    attempt.  The ``code`` is the 6-digit TOTP or an 8-char backup code.
    """
    # SECURITY: enforce auth-specific rate limit to prevent TOTP brute-force.
    # Fail-closed on /auth/* if Redis is down (see Fix 4).
    await check_auth_rate_limit(
        request.client.host if request.client else "unknown",
        path=request.url.path,
    )

    await refuse_blocked_address(session, request)

    # Decode with MFA-specific audience to prevent token misuse
    import jwt as _jwt
    from jwt.exceptions import PyJWTError as _PyJWTError

    try:
        payload = _jwt.decode(
            data.mfa_token,
            settings.jwt_signing_key,
            algorithms=[settings.ALGORITHM],
            options={"require": ["exp", "iat", "sub"]},
            audience="freesdn-mfa",
            issuer="freesdn",
        )
    except _PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA token",
        )

    # Check token revocation
    from app.core.token_blacklist import is_token_blacklisted

    mfa_jti_check = payload.get("jti")
    if mfa_jti_check and await is_token_blacklisted(mfa_jti_check):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA token",
        )

    # Validate token type is specifically mfa_pending
    if payload.get("type") != "mfa_pending":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA token type",
        )

    # SECURITY: bound brute force against this challenge. The token itself is
    # spent only once it has actually completed a login (below) — burning it
    # here made a single mistyped digit unrecoverable. See
    # ``_register_mfa_attempt``.
    mfa_jti = payload.get("jti")
    mfa_exp = payload.get("exp")
    if mfa_jti and mfa_exp:
        await _register_mfa_attempt(str(mfa_jti), mfa_exp)

    user_id = payload.get("sub")
    # SECURITY: lock the user row FOR UPDATE so concurrent
    # /login/mfa requests serialize through the backup-code (and TOTP-step)
    # consume. Without the lock, two parallel requests presenting the SAME
    # backup code both read the same JSON list, both match, both pop+commit —
    # the one-time code authenticates N sessions and a consumed code can be
    # resurrected by a lost update. Not against rows that only refer to the
    # account, for the reason in ``_get_security_mutation_user``: the token is
    # claimed below while the lock is held.
    result = await session.execute(
        select(User)
        .where(User.id == UUID(user_id), User.deleted_at.is_(None))
        .with_for_update(key_share=True)
    )
    user = result.scalar_one_or_none()
    if user is None or not user.mfa_enabled or not user.mfa_secret:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA session",
        )

    # SECURITY: every account-state gate that /login applies
    # must also run here, otherwise /login/mfa becomes a bypass path.
    # Without these checks a disabled / locked / soft-deleted user whose
    # mfa_pending token is still within its 5-minute window can complete
    # MFA and be issued a full access token.
    if getattr(user, "deleted_at", None) is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA session",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is disabled",
        )

    if not await organization_admits(session, user):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA session",
        )

    if user.locked_until and user.locked_until > datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account is temporarily locked due to too many failed attempts. Try again later.",
        )

    # Reject mfa_pending tokens whose tv claim is stale. This prevents
    # reuse of a pending challenge after password change / logout-all /
    # admin-forced revocation (which bump user.token_version).
    token_tv = int(payload.get("tv", 0) or 0)
    user_tv = int(getattr(user, "token_version", 0) or 0)
    if token_tv != user_tv:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA session is no longer valid. Please log in again.",
        )

    # Verify TOTP code or backup code.
    if not _use_mfa_code(user, data.code):
        # Nothing changed; it gives back the row's lock. The security event refers to the
        # account and would wait for it, and this request for the event.
        await session.commit()
        await _audit_failed_login(
            identifier=(user.email or user.username or str(user.id)),
            request=request,
            reason="mfa_failed",
            user=user,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )

    # SECURITY: the challenge succeeded, so spend the mfa_pending token now —
    # it must not be replayable to mint a second session. This runs AFTER
    # verification on purpose; running it before meant a wrong code consumed
    # the challenge and the user could never retry with the right one.
    from app.core.token_blacklist import claim_token_jti

    if not mfa_jti or not mfa_exp or not await claim_token_jti(mfa_jti, mfa_exp):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA token",
        )

    # Successful MFA verification — issue tokens
    user.last_login = datetime.now(UTC)
    user.failed_login_attempts = 0
    await session.commit()

    # Clear the per-username failure window — MFA pass implies the
    # password+TOTP were both correct.
    if user.email:
        await reset_auth_user_rate_limit(user.email)
    if user.username:
        await reset_auth_user_rate_limit(user.username)

    await _audit_auth_event(action="login", request=request, user=user, method="mfa")

    tv = getattr(user, "token_version", 0) or 0
    access_token, access_jti = _create_access_with_jti(
        subject=str(user.id),
        extra_claims={
            "role": user.role,
            "org_id": str(user.organization_id) if user.organization_id else None,
        },
        token_version=tv,
    )
    # Honour the remember-me choice carried from /login via the mfa_pending token.
    remember_me = bool(payload.get("rmb", False))
    refresh_token, refresh_jti = _create_refresh_with_jti(
        subject=str(user.id), token_version=tv, remember_me=remember_me
    )

    await _upsert_session(
        session,
        user_id=user.id,
        refresh_jti=refresh_jti,
        access_jti=access_jti,
        request=request,
        remember_me=remember_me,
    )
    await session.commit()

    # Set httpOnly cookies for browser clients
    from app.core.cookies import set_auth_cookies

    set_auth_cookies(
        response,
        access_token,
        refresh_token,
        refresh_max_age=int(_refresh_token_ttl(remember_me).total_seconds()),
    )

    # SECURITY: slim response — no raw tokens in JSON body.
    return BrowserAuthResponse(expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60)


# ==========================================================================
# Profile
# ==========================================================================


@router.patch("/me", response_model=OwnUserResponse)
async def update_profile(
    data: ProfileUpdateRequest,
    current_user: Annotated[User, Depends(_get_active_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> Any:
    """Update the current user's profile fields."""
    _ALLOWED_PROFILE_FIELDS = {"full_name", "username", "language", "timezone", "avatar_url"}
    update_data = data.model_dump(exclude_unset=True)
    # As when an administrator changes it: a sign-in takes an email or a username in one
    # field, so nobody may name themselves after somebody else's email (E959). The unique
    # index knows usernames only.
    username = update_data.get("username")
    if username is not None and username != current_user.username:
        refuse_another_address_as_username(username, current_user.email)
        taken = await session.execute(
            select(User.id).where(
                or_(func.lower(User.email) == username.lower(), User.username == username),
                User.id != current_user.id,
                User.deleted_at.is_(None),
            )
        )
        if taken.first() is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="That username is already taken.",
            )
    for field, value in update_data.items():
        if field not in _ALLOWED_PROFILE_FIELDS:
            continue
        setattr(current_user, field, value)

    try:
        await session.commit()
    except IntegrityError:
        # username (and email) carry a UNIQUE index; a colliding update would
        # otherwise surface as an opaque 500. Report it as a 409 conflict and
        # keep the wording generic so it isn't a username-enumeration oracle.
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="That username is already taken.",
        )
    await session.refresh(current_user)
    return await _enrich_user_response(session, current_user)
