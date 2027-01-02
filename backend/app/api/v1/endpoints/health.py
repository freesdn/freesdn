# mypy: ignore-errors
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Health Check Endpoints
====================================

Comprehensive health checks for application, database, and Redis.
"""

import asyncio
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.dependencies import require_permissions
from app.core.startup import MODULE_FAILURES, MODULE_FAILURES_ENABLED, SUBSYSTEM_STATUS
from app.core.url_secrets import reply_text
from app.db import get_session

router = APIRouter()


class HealthStatus(StrEnum):
    """Health check status."""

    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"


class ComponentHealth(BaseModel):
    """Health status of a single component."""

    status: HealthStatus
    latency_ms: float | None = None
    details: dict[str, Any] | None = None
    error: str | None = None


class PlatformInfo(BaseModel):
    """Platform/runtime metadata."""

    python_version: str
    fastapi_version: str
    sqlalchemy_version: str
    pydantic_version: str
    cryptography_version: str


class HealthResponse(BaseModel):
    """Full health check response."""

    status: HealthStatus
    app: str
    version: str
    environment: str
    timestamp: datetime
    uptime_seconds: float | None = None
    components: dict[str, ComponentHealth] = {}
    platform: PlatformInfo | None = None


def _get_platform_info() -> PlatformInfo:
    """Collect runtime version metadata."""
    import sys

    import cryptography
    import fastapi
    import pydantic
    import sqlalchemy

    return PlatformInfo(
        python_version=f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        fastapi_version=fastapi.__version__,
        sqlalchemy_version=sqlalchemy.__version__,
        pydantic_version=pydantic.VERSION,
        cryptography_version=cryptography.__version__,
    )


# Track application start time
_start_time = time.time()


async def check_database(session: AsyncSession) -> ComponentHealth:
    """Check database connectivity and latency."""
    start = time.time()
    try:
        # Execute a simple query
        result = await session.execute(text("SELECT 1"))
        result.scalar()
        latency = (time.time() - start) * 1000

        return ComponentHealth(
            status=HealthStatus.HEALTHY,
            latency_ms=round(latency, 2),
            details={"type": "postgresql"},
        )
    except Exception as e:
        return ComponentHealth(
            status=HealthStatus.UNHEALTHY,
            error=reply_text(e),
        )


async def check_redis() -> ComponentHealth:
    """Check Redis connectivity and latency."""
    start = time.time()
    try:
        from app.core.redis_client import get_async_redis

        if not settings.REDIS_URL:
            return ComponentHealth(
                status=HealthStatus.HEALTHY,
                details={"enabled": False, "message": "Redis not configured"},
            )

        # Sentinel-aware (HA): resolves + pings the current master.
        client = get_async_redis()
        await client.ping()
        latency = (time.time() - start) * 1000

        # Get some Redis info
        info = await client.info("server")
        await client.close()

        return ComponentHealth(
            status=HealthStatus.HEALTHY,
            latency_ms=round(latency, 2),
            details={
                "version": info.get("redis_version"),
                "uptime_days": info.get("uptime_in_days"),
            },
        )
    except Exception as e:
        return ComponentHealth(
            status=HealthStatus.UNHEALTHY,
            error=reply_text(e),
        )


async def check_log_database(timeout: float) -> ComponentHealth | None:
    """Check the log database (metrics and events); None when none is configured.

    The health routes never looked at it and said "healthy" while it was down (E1191).
    DEGRADED, never UNHEALTHY: everything else works without it, as readiness has it.
    """
    from app.db.session import readiness_logdb_engine

    if readiness_logdb_engine is None:
        return None
    start = time.monotonic()
    try:
        await _probe_db_engine(readiness_logdb_engine, timeout)
    except Exception as e:
        return ComponentHealth(
            status=HealthStatus.DEGRADED,
            error="The log database does not answer",
            details={
                "message": "Metrics and events are not recorded or shown until it is back",
                "reason": type(e).__name__,
            },
        )
    return ComponentHealth(
        status=HealthStatus.HEALTHY,
        latency_ms=round((time.monotonic() - start) * 1000, 2),
        details={"type": "postgresql"},
    )


async def _count_celery_workers(celery_app: Any) -> int | None:
    """Best-effort count of live Celery workers via ``inspect()``.

    Returns the number of responding workers, or ``None`` if the broadcast
    could not be completed (no reply within the timeout, broker error, etc.).
    ``inspect()`` is a synchronous, blocking broadcast, so it is offloaded to a
    thread and bounded by an overall timeout to avoid stalling the event loop.
    This is purely informational — callers must treat ``None`` as "count
    unavailable", never as "no workers".
    """
    try:
        from app.core.celery_app import celery_app as _app

        app = celery_app or _app

        def _ping() -> int | None:
            # Short per-broadcast timeout; ping() returns {hostname: {"ok": "pong"}}
            replies = app.control.inspect(timeout=1.0).ping()
            return len(replies) if replies else None

        return await asyncio.wait_for(asyncio.to_thread(_ping), timeout=2.0)
    except Exception:
        return None


async def check_celery(*, count_workers: bool = True) -> ComponentHealth:
    """Check Celery worker liveness via a TTL-based heartbeat key in Redis.

    We avoid ``celery.control.inspect().ping()`` because with a solo pool
    (concurrency=1) the worker thread is blocked executing tasks and cannot
    respond to broadcast pings, causing false-negative "degraded" signals.

    We also avoid scanning ``_kombu.binding.*`` keys because those persist
    after startup and prove queue declaration, not live worker health.

    Instead, we use a **real heartbeat**: the Celery beat scheduler dispatches
    a lightweight ``worker.heartbeat`` task every 30 seconds, which writes
    the Redis key ``freesdn:worker:heartbeat`` with a 90-second TTL.  If the
    key exists and the timestamp is recent, the worker is alive.  If the key
    is missing (expired), the worker has not completed a task in >90 seconds
    and is likely down.

    The Redis check uses GET (O(1)), not KEYS/SCAN (O(N)).

    ``count_workers=False`` leaves out the number of live workers: asking for it
    sends a message to every worker and always waits a full second.
    """
    start = time.monotonic()
    try:
        from app.core.celery_app import celery_app
        from app.core.redis_client import get_async_redis

        # Worker heartbeat is written to the broker DB (1). Sentinel-aware so the
        # check follows a failover instead of pinging a dead master.
        r = get_async_redis(db=1, decode_responses=True)
        try:
            # O(1) GET — checks the TTL heartbeat key written by the worker
            heartbeat = await r.get("freesdn:worker:heartbeat")
            latency = (time.monotonic() - start) * 1000

            if heartbeat:
                details: dict[str, Any] = {
                    "last_heartbeat": heartbeat,
                    "mechanism": "ttl_heartbeat",
                }
                # Best-effort live worker count. ``inspect()`` is a blocking
                # broadcast call, so it runs in a thread with a short timeout
                # and is fully exception-safe — failure simply omits the
                # ``workers`` detail rather than regressing the (already
                # determined) HEALTHY liveness verdict above.
                worker_count = await _count_celery_workers(celery_app) if count_workers else None
                if worker_count is not None:
                    details["workers"] = worker_count

                return ComponentHealth(
                    status=HealthStatus.HEALTHY,
                    latency_ms=round(latency, 1),
                    details=details,
                )

            # Heartbeat key missing — worker may have just started or is down.
            # Fall back: check if queue binding keys exist (proves worker
            # connected to broker at least once since Redis started).
            cursor, bindings = await r.scan(cursor=0, match="_kombu.binding.*", count=5)
            latency = (time.monotonic() - start) * 1000

            if bindings:
                # Queues exist but no recent heartbeat — worker may be starting
                return ComponentHealth(
                    status=HealthStatus.DEGRADED,
                    latency_ms=round(latency, 1),
                    details={
                        "message": "Queues registered but no recent worker heartbeat",
                        "queues_found": len(bindings),
                    },
                )

            return ComponentHealth(
                status=HealthStatus.DEGRADED,
                latency_ms=round(latency, 1),
                details={"message": "No worker heartbeat or queue bindings found"},
            )
        finally:
            await r.aclose()
    except Exception:
        latency = (time.monotonic() - start) * 1000
        return ComponentHealth(
            status=HealthStatus.DEGRADED,
            latency_ms=round(latency, 1),
            error="Celery broker check failed",
            details={"message": "Could not query broker for worker state"},
        )


def aggregate_status(components: dict[str, ComponentHealth]) -> HealthStatus:
    """Determine overall status from component statuses."""
    statuses = [c.status for c in components.values()]

    if any(s == HealthStatus.UNHEALTHY for s in statuses):
        return HealthStatus.UNHEALTHY
    if any(s == HealthStatus.DEGRADED for s in statuses):
        return HealthStatus.DEGRADED
    return HealthStatus.HEALTHY


class ComponentStatusOnly(BaseModel):
    """Per-component status with no latency/error detail (public view)."""

    status: HealthStatus


class PublicHealthResponse(BaseModel):
    """Minimal, unauthenticated health payload.

    Deliberately status-only: per-component ``{status}`` but NO
    latencies, dependency/package versions, app version, or
    environment — those are reconnaissance signals (version targeting,
    infra fingerprinting) and live behind the authenticated
    /health/detail endpoint. Component shape stays an
    object so existing dashboard consumers reading
    ``components.{x}.status`` keep working.
    """

    status: HealthStatus
    timestamp: datetime
    components: dict[str, ComponentStatusOnly] = {}


def _modules_component(current: ComponentHealth | None) -> ComponentHealth | None:
    """The modules that failed at startup, by id and step, and which of them an
    organization has turned on; ``current`` (the loading's own failure) is kept and
    told more. None when every module came up (B24)."""
    if not MODULE_FAILURES:
        return current
    details = dict(current.details or {}) if current is not None else {}
    details.update(
        {
            "reason": details.get("reason") or "module(s) failed at startup",
            "failed": dict(sorted(MODULE_FAILURES.items())),
            "enabled": sorted(MODULE_FAILURES_ENABLED),
        }
    )
    return ComponentHealth(status=HealthStatus.DEGRADED, details=details)


async def _collect_components(
    session: AsyncSession, *, count_workers: bool
) -> dict[str, ComponentHealth]:
    """Run all component checks concurrently and assemble the map."""
    db_check, redis_check, celery_check, log_check = await asyncio.gather(
        check_database(session),
        check_redis(),
        check_celery(count_workers=count_workers),
        # Shorter for the public route, which holds a connection until it answers (E1190).
        check_log_database(3.0 if count_workers else 1.0),
        return_exceptions=True,
    )
    components: dict[str, ComponentHealth] = {}
    components["database"] = (
        ComponentHealth(status=HealthStatus.UNHEALTHY)
        if isinstance(db_check, Exception)
        else db_check
    )
    components["redis"] = (
        ComponentHealth(status=HealthStatus.UNHEALTHY)
        if isinstance(redis_check, Exception)
        else redis_check
    )
    components["celery"] = (
        ComponentHealth(status=HealthStatus.DEGRADED)
        if isinstance(celery_check, Exception)
        else celery_check
    )
    if log_check is not None:
        components["logdb"] = (
            ComponentHealth(status=HealthStatus.DEGRADED)
            if isinstance(log_check, Exception)
            else log_check
        )
    for name, st in SUBSYSTEM_STATUS.items():
        if st != "healthy":
            components[name] = ComponentHealth(
                status=HealthStatus.DEGRADED,
                details={"reason": "failed during startup"},
            )

    modules = _modules_component(components.get("modules"))
    if modules is not None:
        components["modules"] = modules

    # SUBSYSTEM_STATUS is a STARTUP snapshot -- it answers "did this come up",
    # not "is it working now". A plugin that starts cleanly and then fails every
    # event afterwards left the subsystem reading healthy forever. Supervision
    # knows the current answer, so ask it.
    try:
        from app.plugins.supervision import supervisor

        quarantined = supervisor.quarantined_plugins()
        if quarantined:
            components["plugins"] = ComponentHealth(
                status=HealthStatus.DEGRADED,
                details={
                    "reason": "plugin(s) quarantined after repeated failures",
                    "quarantined": quarantined,
                },
            )
    except Exception:  # pragma: no cover - health must never fail on its own probe
        pass  # a probe failure must not turn a health check into a 500

    return components


def _database_backup_component() -> ComponentHealth:
    """pg-backup's dumps, judged like its own healthcheck (authenticated view only).

    DEGRADED, never UNHEALTHY: the controller works without them, but an install
    with no recent restorable database backup must not read as fully healthy.
    ``unknown`` (status volume not mounted, e.g. outside Compose) stays healthy.
    """
    from app.services.database_backup_status import read_database_backup_status

    backup = read_database_backup_status()
    return ComponentHealth(
        status=HealthStatus.DEGRADED if backup.severity == "critical" else HealthStatus.HEALTHY,
        details={
            "state": backup.state,
            "reason": backup.reason,
            "encrypted": backup.encrypted,
            "last_success_at": backup.last_success_at.isoformat()
            if backup.last_success_at
            else None,
        },
    )


async def _celery_queues_component() -> ComponentHealth:
    """Per-queue heartbeats (authenticated view only).

    DEGRADED when any queue some worker of this install consumes has not run
    its heartbeat task within CELERY_QUEUE_STALE_SECONDS, or when tasks are
    waiting in a queue no worker consumes. A queue this tier does not run is
    reported ``not_consumed`` and does not degrade anything.
    """
    from app.core.queue_heartbeat import STALLED, queue_status

    try:
        queues = await asyncio.wait_for(asyncio.to_thread(queue_status), timeout=5.0)
    except Exception:  # noqa: BLE001 - health must never fail on its own probe
        return ComponentHealth(
            status=HealthStatus.DEGRADED,
            error="Queue heartbeats unavailable",
            details={"message": "Could not read the per-queue heartbeats"},
        )
    stalled = sorted(name for name, q in queues.items() if q["state"] == STALLED)
    return ComponentHealth(
        status=HealthStatus.DEGRADED if stalled else HealthStatus.HEALTHY,
        details={"stalled": stalled, "queues": queues},
    )


#: Anybody may ask how FreeSDN is, as often as they like: the limit per minute leaves these
#: routes out. A check opens connections to the databases and to Valkey, so whoever asks within
#: a second gets the same answer, and whoever asks meanwhile waits for it (E1946).
ANSWER_KEPT_SECONDS = 1.0
_answers: dict[str, tuple[float, Any]] = {}
_asking: dict[str, asyncio.Lock] = {}


async def _one_for_all(route: str, check: Callable[[], Awaitable[Any]]) -> Any:
    async with _asking.setdefault(route, asyncio.Lock()):
        kept = _answers.get(route)
        if kept is None or time.monotonic() - kept[0] >= ANSWER_KEPT_SECONDS:
            answer = await check()
            kept = _answers[route] = (time.monotonic(), answer)
        return kept[1]


@router.get("/", response_model=PublicHealthResponse)
async def health_check(
    session: AsyncSession = Depends(get_session),
) -> Any:
    """
    Public health check endpoint — status only.

    Returns overall + per-component status (healthy/degraded/unhealthy)
    with NO versions, latencies, or infra metadata. Use the
    authenticated /health/detail for the full picture.
    """

    async def _check() -> PublicHealthResponse:
        # Anyone may call this, and it holds a database connection until it answers: no
        # question to every worker here, whose count the answer does not show anyway (E1190).
        components = await _collect_components(session, count_workers=False)
        shown = {name: ComponentStatusOnly(status=c.status) for name, c in components.items()}
        return PublicHealthResponse(
            status=aggregate_status(components), timestamp=datetime.now(UTC), components=shown
        )

    return await _one_for_all("/", _check)


@router.get("/detail", response_model=HealthResponse)
async def health_detail(
    session: AsyncSession = Depends(get_session),
    _user: Any = Depends(require_permissions("settings:read")),
) -> Any:
    """
    Full health detail — authenticated (settings:read).

    Includes component latencies, dependency/package versions, app
    version, environment, and uptime. Gated because this is
    infrastructure-grade metadata, not something anonymous callers
    should be able to fingerprint.
    """
    components = await _collect_components(session, count_workers=True)
    components["database_backups"] = _database_backup_component()
    components["celery_queues"] = await _celery_queues_component()
    return HealthResponse(
        status=aggregate_status(components),
        app=settings.APP_NAME,
        version=settings.APP_VERSION,
        environment=settings.ENVIRONMENT,
        timestamp=datetime.now(UTC),
        uptime_seconds=round(time.time() - _start_time, 2),
        components=components,
        platform=_get_platform_info(),
    )


async def _probe_db_engine(eng: Any, timeout: float = 6.0) -> None:
    """Fail-fast connectivity probe on a FRESH connection — acquisition INCLUDED
    in the timeout.

    Readiness must NOT use the pooled request session for its gate: a FROZEN DB
    (disk-full / failover-in-progress / network partition — i.e. hangs rather than
    cleanly refusing) makes the pool checkout + ``pool_pre_ping`` SELECT 1 block
    for the full OS TCP timeout (minutes). With ``Depends(get_session)`` that hang
    happens BEFORE the endpoint body, so the per-check ``wait_for`` never fires —
    every readiness request then ties up a gunicorn worker until the pool is
    exhausted and the whole instance stops serving even ``/live``. Wrapping a
    fresh ``engine.connect()`` in ``wait_for`` bounds connect AND query, so a
    frozen DB yields a clean 503 in ``timeout`` seconds. (Battle-tested: before
    this, /ready hung 35s+ under a paused Postgres.)
    """

    async def _run() -> None:
        async with eng.connect() as conn:
            await conn.execute(text("SELECT 1"))

    await asyncio.wait_for(_run(), timeout=timeout)


@router.get("/ready")
async def readiness_check() -> Any:
    """
    Kubernetes / load-balancer readiness probe.

    HARD-gates (503) on what makes THIS instance unable to serve: the per-instance
    primary DB connection and critical subsystems (event_bus, modules). Redis and
    LogDB are PROBED and REPORTED in the payload but do NOT gate by default —
    they are SHARED dependencies, so hard-gating readiness on them would make a
    transient Redis blip (or the ~9s Sentinel failover window) pull EVERY instance
    out of the LB at once → a cascading full outage. Set READINESS_STRICT_DEPS=true
    to also 503 on Redis/LogDB.

    Uses fresh, time-boxed connections (NOT the pooled request session) so a
    frozen DB fails fast at 503 instead of hanging — see _probe_db_engine.
    """
    ready, content = await _one_for_all("/ready", _readiness)
    return content if ready else JSONResponse(status_code=503, content=content)


async def _readiness() -> tuple[bool, dict[str, Any]]:
    from app.db.session import readiness_engine, readiness_logdb_engine

    checks: dict[str, str] = {}
    hard_failures: list[str] = []

    # Primary DB — hard gate (per-instance; a stuck instance must be pulled).
    # readiness_engine = NullPool + asyncpg connect/command timeouts → fails fast
    # on a frozen DB (the main pool would hang; see _probe_db_engine).
    try:
        await _probe_db_engine(readiness_engine)
        checks["database"] = "ok"
    except Exception:
        checks["database"] = "unreachable"
        hard_failures.append("database")

    # Redis/Valkey — probe + report (shared; Sentinel HA recovers a master loss).
    try:
        rc = await asyncio.wait_for(check_redis(), timeout=3)
        checks["redis"] = rc.status.value
    except Exception:
        checks["redis"] = "unreachable"

    # LogDB — probe + report (shared, single-node time-series DB).
    if readiness_logdb_engine is None:
        checks["logdb"] = "disabled"
    else:
        try:
            await _probe_db_engine(readiness_logdb_engine)
            checks["logdb"] = "ok"
        except Exception:
            checks["logdb"] = "unreachable"

    # Critical subsystems — hard gate (existing behavior).
    critical = ["modules", "event_bus"]
    degraded = [s for s in critical if SUBSYSTEM_STATUS.get(s) == "degraded"]

    # Optional strict gating on the shared deps (off by default — see docstring).
    if settings.READINESS_STRICT_DEPS:
        hard_failures += [
            d for d in ("redis", "logdb") if checks.get(d) in ("unreachable", "unhealthy")
        ]

    if hard_failures or degraded:
        return False, {
            "status": "not_ready",
            "failed": hard_failures,
            "degraded_subsystems": degraded,
            "checks": checks,
        }

    return True, {"status": "ready", "checks": checks}


@router.get("/live")
async def liveness_check() -> Any:
    """
    Kubernetes liveness probe endpoint.

    Indicates the application is running.
    Always returns 200 unless the process is dead.
    """
    return {"status": "alive", "timestamp": datetime.now(UTC).isoformat()}
