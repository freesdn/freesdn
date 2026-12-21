# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""
FreeSDN - Database Session Management
==========================================

Async SQLAlchemy engine and session configuration with connection pooling.

Dual-database architecture:
  - Primary (PostgreSQL)  : relational data (users, devices, config, etc.)
  - LogDB  (TimescaleDB)  : time-series data (metrics, health checks, events)
"""

import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import settings

logger = logging.getLogger(__name__)

# =========================================================================
# Primary Database (PostgreSQL) — relational data
# =========================================================================

# SQL parameters can include credentials and imported configuration. Keep them
# out of engine logs and SQLAlchemy error parameter dumps, even with DEBUG/echo.
# Driver error text and literal SQL still require safe handling at boundaries.
# Create async engine with connection pooling
engine = create_async_engine(
    str(settings.DATABASE_URL),
    hide_parameters=True,
    echo=settings.DEBUG,
    pool_size=settings.DB_POOL_SIZE,
    max_overflow=settings.DB_MAX_OVERFLOW,
    pool_timeout=settings.DB_POOL_TIMEOUT,
    pool_pre_ping=True,  # Verify connections before use
    # Disable prepared statements — required for PgBouncer transaction mode
    connect_args={"statement_cache_size": 0},
)

# Create async session factory
async_session_factory = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)

# Alias for backwards compatibility
AsyncSessionLocal = async_session_factory

# Best-effort audit-trail engine — a DEDICATED NullPool engine for the
# fire-and-forget security audit writes (auth failed-login + login-event records)
# that run on their OWN short-lived session, decoupled from the request
# transaction. NullPool means each write opens and CLOSES its own connection, so a
# connection is never left bound to a finished event loop — which under the
# per-test-event-loop harness would otherwise surface as "Event loop is closed"
# when a later test's loop finalizes a pooled connection. Audit writes are
# infrequent + best-effort, so the connect-per-write cost is irrelevant.
_audit_engine = create_async_engine(
    str(settings.DATABASE_URL),
    hide_parameters=True,
    poolclass=NullPool,
    connect_args={"statement_cache_size": 0},
)
audit_session_factory = async_sessionmaker(
    _audit_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)

# Structural soft-delete defence (Pattern 1). Registered on the global Session
# class so it covers every factory above (main / celery / readiness); only
# affects SoftDeleteMixin entities, so LogDB/other sessions are untouched.
# Default OFF — see app/db/soft_delete_filter.py.
if settings.ENABLE_SOFT_DELETE_GLOBAL_FILTER:
    from app.db.soft_delete_filter import register_soft_delete_filter

    register_soft_delete_filter()
    logger.info(
        "Soft-delete global filter ENABLED — 'deleted_at IS NULL' injected into "
        "ORM selects/get/relationship loads (opt out per query with "
        "execution_options(include_deleted=True))"
    )


# -------------------------------------------------------------------------
# Readiness-probe engine (fail-fast)
# -------------------------------------------------------------------------
# The /health/ready DB gate must FAIL FAST on a FROZEN database (disk-full,
# failover-in-progress, network partition — a hang, not a clean refusal). The
# main pooled engine is wrong for this: pool checkout + pool_pre_ping hang on a
# frozen peer, and even asyncio.wait_for can't unblock it — cancelling an asyncpg
# op stuck on a frozen socket waits on a cancel handshake to the same frozen
# server. So readiness uses a DEDICATED NullPool engine with asyncpg-level
# ``timeout`` (connect) + ``command_timeout`` (query): asyncpg bounds the op at
# the protocol layer and a frozen DB yields a clean error in ~3s instead of
# hanging the probe (and the gunicorn worker) for the OS TCP timeout.
_READINESS_TIMEOUT_S = 3
readiness_engine = create_async_engine(
    str(settings.DATABASE_URL),
    hide_parameters=True,
    poolclass=NullPool,
    connect_args={
        "timeout": _READINESS_TIMEOUT_S,
        "command_timeout": _READINESS_TIMEOUT_S,
        "statement_cache_size": 0,
    },
)

# Revocations commit independently before issuing a refresh. NullPool supports
# HTTP and background event loops; driver timeouts bound storage failure.
security_engine = create_async_engine(
    str(settings.DATABASE_URL),
    hide_parameters=True,
    poolclass=NullPool,
    connect_args={"timeout": 3, "command_timeout": 3, "statement_cache_size": 0},
)
security_session_factory = async_sessionmaker(
    security_engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
)

# A live device action's hold on the read-only switch (RO-2, app/core/controller_reach.py):
# a connection of its own, opened and closed with the action, so it never waits behind the
# pooled engine's checkouts and never outlives the action's event loop. Its lock wait is
# bounded by the hold's own deadline and lock_timeout, not a command timeout.
hold_engine = create_async_engine(
    str(settings.DATABASE_URL),
    hide_parameters=True,
    poolclass=NullPool,
    connect_args={"timeout": 5, "statement_cache_size": 0},
)


# -------------------------------------------------------------------------
# Celery / background-task session factory  (NullPool – no connection reuse)
# -------------------------------------------------------------------------
# asyncio.run() creates a fresh event loop every call.  Pooled connections
# from the "main" engine are still bound to the *previous* loop, which
# triggers "Future attached to a different loop".  NullPool avoids this by
# opening (and closing) a new connection for every session.

_celery_engine = create_async_engine(
    str(settings.DATABASE_URL),
    hide_parameters=True,
    echo=settings.DEBUG,
    poolclass=NullPool,
    pool_pre_ping=True,
    connect_args={"statement_cache_size": 0},
)

celery_session_factory = async_sessionmaker(
    _celery_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)

CelerySessionLocal = celery_session_factory


# Durable automation runs keep their leases and record their steps on connections of
# their own: the main pool's connections are what actions' handlers hold, some through
# a slow call (an LLM provider's, up to five minutes), and renewals that waited for one
# let the lease lapse under a live action (recovery then closed its run). Its first
# RUN_DB_RESERVED connections are opened once and kept (``reserve_run_connections``,
# from the runtime's start and every recovery pass), so a database that refuses new
# connections still takes a run's bookkeeping; behind PgBouncer they go to a database
# alias with a server pool of its own (RUN_DB_NAME). Short transactions only: a
# command is bounded by the driver, as is a connect.
#
# A connect is bounded far below the run's shortest window (a result asked once more at
# shutdown has three tenths of RUN_LEASE_SECONDS, eighteen seconds): with both reserved
# connections in use a write opens an overflow one, and a connect that does not answer
# must not take the whole window while a reserved connection comes back; the next
# attempt gets it.
RUN_DB_CONNECT_TIMEOUT = 3.0
#: How long a run's bookkeeping waits for a pooled connection of its own.
RUN_DB_POOL_TIMEOUT = 5.0


def build_run_engine(url: str, reserved: int | None = None) -> AsyncEngine:
    """The run path's engine: ``reserved`` (RUN_DB_RESERVED) connections held, more
    opened when needed. 0 holds none (a connection per step, no reservation): the test
    suite's default, where a held connection would outlive each test's event loop."""
    held = settings.RUN_DB_RESERVED if reserved is None else reserved
    connect_args = {
        "statement_cache_size": 0,
        "timeout": RUN_DB_CONNECT_TIMEOUT,
        "command_timeout": 30,
    }
    if held <= 0:
        return create_async_engine(
            url, hide_parameters=True, poolclass=NullPool, connect_args=connect_args
        )
    return create_async_engine(
        url,
        hide_parameters=True,
        pool_size=held,
        max_overflow=max(0, settings.RUN_DB_MAX_OVERFLOW),
        pool_timeout=RUN_DB_POOL_TIMEOUT,
        pool_pre_ping=True,
        connect_args=connect_args,
    )


run_engine = build_run_engine(settings.run_database_url)

run_session_factory = async_sessionmaker(
    run_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


def build_result_engine(url: str, reserved: int | None = None) -> AsyncEngine:
    """The engine a durable run keeps each finished action's result through
    (``core.automation_run_results``, G03-6): one connection of its own, held open by
    :func:`reserve_run_connections` and used for nothing else, so a database at its
    connection limit, or a run pool whose connections all wait on a locked row, still
    takes the result. 0 reserved (RUN_DB_RESERVED, the test suite's default): a
    connection per insert, none held."""
    held = settings.RUN_DB_RESERVED if reserved is None else reserved
    connect_args = {
        "statement_cache_size": 0,
        "timeout": RUN_DB_CONNECT_TIMEOUT,
        "command_timeout": 30,
    }
    if held <= 0:
        return create_async_engine(
            url, hide_parameters=True, poolclass=NullPool, connect_args=connect_args
        )
    return create_async_engine(
        url,
        hide_parameters=True,
        pool_size=1,
        max_overflow=0,
        pool_timeout=RUN_DB_POOL_TIMEOUT,
        pool_pre_ping=True,
        connect_args=connect_args,
    )


result_engine = build_result_engine(settings.result_database_url)

result_session_factory = async_sessionmaker(
    result_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


async def _hold_result_connection() -> None:
    """Open, or check, the one connection runs keep their results through
    (:func:`build_result_engine`), and keep it in its pool. Best effort."""
    from sqlalchemy import text

    bound = result_session_factory.kw.get("bind")
    if not isinstance(bound, AsyncEngine) or getattr(bound.pool, "size", None) is None:
        return  # none held (RUN_DB_RESERVED=0)
    try:
        async with bound.connect() as connection:
            await connection.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001 - the run pool's own are still checked
        logger.warning(
            "Automation runs could not hold the connection they keep results through: %s",
            type(exc).__name__,
        )


async def reserve_run_connections() -> int:
    """Open the run path's reserved connections, or check the ones held, and keep them
    in its pool; how many are held. A connection the database or PgBouncer dropped is
    opened again here while capacity allows, not first when a run needs it."""
    from sqlalchemy import text

    await _hold_result_connection()
    bound = run_session_factory.kw.get("bind")
    size = getattr(bound.pool, "size", None) if isinstance(bound, AsyncEngine) else None
    if bound is None or size is None:
        return 0  # no reservation (RUN_DB_RESERVED=0)
    held: list[Any] = []
    try:
        for _ in range(size()):
            connection = await bound.connect()
            held.append(connection)
            await connection.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "Automation runs hold %d of their reserved database connections: %s",
            len(held),
            type(exc).__name__,
        )
    finally:
        for connection in held:
            try:
                await connection.close()  # back to the pool, held there
            except Exception as exc:  # noqa: BLE001 - one that fails leaves the others
                logger.warning(
                    "Automation runs could not hand a reserved database connection back: %s",
                    type(exc).__name__,
                )
    return len(held)


# =========================================================================
# LogDB (TimescaleDB) — time-series data  (MANDATORY)
# =========================================================================
# LogDB is required for all time-series operations (metrics, health checks,
# heartbeats, events).  Config validates LOGDB_URL in production/staging.
# In development without LOGDB_URL, engines are None and callers will
# receive a clear RuntimeError rather than silently routing to primary.

logdb_engine = None
logdb_session_factory = None
LogDBSessionLocal = None
# Dedicated fail-fast LogDB engine for the readiness probe (see readiness_engine).
readiness_logdb_engine = None

_celery_logdb_engine = None
celery_logdb_session_factory = None
CeleryLogDBSessionLocal = None

if settings.LOGDB_URL:
    logdb_engine = create_async_engine(
        settings.LOGDB_URL,
        hide_parameters=True,
        echo=settings.DEBUG,
        pool_size=settings.LOGDB_POOL_SIZE,
        max_overflow=settings.LOGDB_MAX_OVERFLOW,
        pool_timeout=settings.DB_POOL_TIMEOUT,
        pool_pre_ping=True,
        connect_args={"statement_cache_size": 0},
    )
    readiness_logdb_engine = create_async_engine(
        settings.LOGDB_URL,
        hide_parameters=True,
        poolclass=NullPool,
        connect_args={
            "timeout": _READINESS_TIMEOUT_S,
            "command_timeout": _READINESS_TIMEOUT_S,
            "statement_cache_size": 0,
        },
    )
    logdb_session_factory = async_sessionmaker(
        logdb_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )
    LogDBSessionLocal = logdb_session_factory

    _celery_logdb_engine = create_async_engine(
        settings.LOGDB_URL,
        hide_parameters=True,
        echo=settings.DEBUG,
        poolclass=NullPool,
        pool_pre_ping=True,
        connect_args={"statement_cache_size": 0},
    )
    celery_logdb_session_factory = async_sessionmaker(
        _celery_logdb_engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autocommit=False,
        autoflush=False,
    )
    CeleryLogDBSessionLocal = celery_logdb_session_factory
    logger.info("LogDB (TimescaleDB) engine configured: %s", settings.LOGDB_URL.split("@")[-1])
else:
    logger.warning("LOGDB_URL not set — time-series features will be unavailable")


def get_logdb_celery_factory() -> async_sessionmaker[AsyncSession]:
    """Return the Celery logdb session factory.  Raises if LogDB is not configured."""
    if CeleryLogDBSessionLocal is None:
        raise RuntimeError("LogDB is not configured. Set LOGDB_URL to enable time-series features.")
    return CeleryLogDBSessionLocal


def get_logdb_factory() -> async_sessionmaker[AsyncSession]:
    """Return the logdb session factory.  Raises if LogDB is not configured."""
    if logdb_session_factory is None:
        raise RuntimeError("LogDB is not configured. Set LOGDB_URL to enable time-series features.")
    return logdb_session_factory


async def get_session() -> AsyncGenerator[AsyncSession]:
    """
    FastAPI dependency for primary database sessions.

    Yields an async session and ensures proper cleanup.
    """
    async with async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def get_logdb_session() -> AsyncGenerator[AsyncSession]:
    """
    FastAPI dependency for LogDB (TimescaleDB) sessions.

    Raises RuntimeError if LOGDB_URL is not configured.
    """
    factory = get_logdb_factory()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


@asynccontextmanager
async def get_session_context() -> AsyncGenerator[AsyncSession]:
    """
    Context manager for database sessions outside of FastAPI.

    Useful for Celery tasks and background jobs.
    """
    async with async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


# For testing - create engine without connection pooling
def create_test_engine() -> Any:
    """Create a test engine without connection pooling."""
    return create_async_engine(
        str(settings.DATABASE_URL),
        hide_parameters=True,
        echo=True,
        poolclass=NullPool,
    )


async def dispose_api_engines() -> None:
    """Close API-owned pools before their event loop exits.

    NullPool worker engines are intentionally separate from application lifespan.
    Disposing recreates each pool on subsequent use, so repeated lifespans work.
    """
    import asyncio

    engines = (
        engine,
        _audit_engine,
        run_engine,
        result_engine,
        readiness_engine,
        logdb_engine,
        readiness_logdb_engine,
    )
    results = await asyncio.gather(
        *(item.dispose() for item in engines if item is not None), return_exceptions=True
    )
    for result in results:
        if isinstance(result, BaseException):
            logger.warning("Database pool cleanup failed: %s", type(result).__name__)
