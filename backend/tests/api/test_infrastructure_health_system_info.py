# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Settings > System reads its database and cache rows from this endpoint.

The page showed constants ("Schemas: 18", LogDB "Enabled" on every tier, a
fixed pool string) and labelled Valkey's Redis-compatible ``redis_version`` as
the cache's version. The endpoint now returns the schema count, the pool
settings, whether a LogDB is configured and answering, and the cache server's
own name and version. Versions stay admin-only, including the one the cache
check puts in its component details.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

import app.api.v1.endpoints.health as health
import app.db.session as db_session
from app.api.v1.endpoints.enterprise import get_infrastructure_health
from app.api.v1.endpoints.health import ComponentHealth, HealthStatus
from app.modules.registry import module_registry


class _Result:
    def __init__(self, value: Any) -> None:
        self._value = value

    def scalar(self) -> Any:
        return self._value


class _Db:
    async def execute(self, statement: Any) -> _Result:
        sql = str(statement)
        if "server_version" in sql:
            return _Result("18.1 (Debian 18.1-1)")
        if "pg_namespace" in sql:
            return _Result(17)
        raise AssertionError(sql)


class _Cache:
    def __init__(self, info: dict[str, Any]) -> None:
        self._info = info

    async def info(self, _section: str) -> dict[str, Any]:
        return self._info

    async def aclose(self) -> None:
        return None


def _user(admin: bool) -> Any:
    return SimpleNamespace(
        is_superuser=False,
        role="admin" if admin else "viewer",
        has_permission=lambda perm: admin and perm == "system:read",
    )


@pytest.fixture
def checks(monkeypatch):
    async def ok(*_a: Any) -> ComponentHealth:
        return ComponentHealth(status=HealthStatus.HEALTHY, latency_ms=1.0, details={})

    async def cache_ok() -> ComponentHealth:
        return ComponentHealth(
            status=HealthStatus.HEALTHY,
            latency_ms=1.0,
            details={"version": "7.2.4", "uptime_days": 3},
        )

    monkeypatch.setattr(health, "check_database", ok)
    monkeypatch.setattr(health, "check_celery", ok)
    monkeypatch.setattr(health, "check_redis", cache_ok)

    def use_cache(info: dict[str, Any]) -> None:
        import app.core.redis_client as redis_client

        monkeypatch.setattr(
            redis_client, "get_async_redis", lambda **_kw: _Cache(info), raising=True
        )

    def use_logdb(engine: Any, answers: bool = True) -> None:
        monkeypatch.setattr(db_session, "readiness_logdb_engine", engine)

        async def probe(_eng: Any, timeout: float = 6.0) -> None:
            if not answers:
                raise TimeoutError

        monkeypatch.setattr(health, "_probe_db_engine", probe)

    return SimpleNamespace(use_cache=use_cache, use_logdb=use_logdb)


async def test_admin_sees_valkey_by_its_own_version_and_the_real_database_rows(checks) -> None:
    checks.use_cache({"redis_version": "7.2.4", "valkey_version": "9.0.1", "server_name": "valkey"})
    checks.use_logdb(object())
    body = await get_infrastructure_health(db=_Db(), user=_user(admin=True))
    assert (body.platform.cache_server, body.platform.cache_version) == ("valkey", "9.0.1")
    assert body.platform.redis_version == "7.2.4"
    assert body.database.schema_count == 17
    assert body.database.pool_size > 0 and body.database.pool_max_overflow >= 0
    assert (body.database.logdb_configured, body.database.logdb_connected) == (True, True)
    cache = next(c for c in body.components if c.name == "redis")
    assert cache.details["version"] == "7.2.4"
    assert body.platform.modules_loaded == sorted(module_registry.modules)


async def test_redis_server_is_named_redis(checks) -> None:
    checks.use_cache({"redis_version": "7.4.1"})
    checks.use_logdb(None)
    body = await get_infrastructure_health(db=_Db(), user=_user(admin=True))
    assert (body.platform.cache_server, body.platform.cache_version) == ("redis", "7.4.1")


async def test_lite_without_logdb_says_so(checks) -> None:
    checks.use_cache({})
    checks.use_logdb(None)
    body = await get_infrastructure_health(db=_Db(), user=_user(admin=True))
    assert (body.database.logdb_configured, body.database.logdb_connected) == (False, None)


async def test_logdb_that_does_not_answer_is_reported(checks) -> None:
    checks.use_cache({})
    checks.use_logdb(object(), answers=False)
    body = await get_infrastructure_health(db=_Db(), user=_user(admin=True))
    assert (body.database.logdb_configured, body.database.logdb_connected) == (True, False)


async def test_non_admin_gets_no_versions_and_no_pool_details(checks) -> None:
    checks.use_cache({"redis_version": "7.2.4", "valkey_version": "9.0.1"})
    checks.use_logdb(object())
    body = await get_infrastructure_health(db=_Db(), user=_user(admin=False))
    assert body.platform.cache_server is None and body.platform.cache_version is None
    assert body.platform.redis_version is None
    cache = next(c for c in body.components if c.name == "redis")
    assert "version" not in cache.details
    assert body.database.schema_count is None and body.database.pool_size is None
    assert body.platform.modules_loaded is None
    assert body.database.logdb_connected is True
