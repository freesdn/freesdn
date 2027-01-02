# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""What it costs when many ask the health routes at the same time (E1946).

Anybody may ask, and the limit per minute leaves these routes out, so that a load balancer is
never refused. Each request opened connections of its own to both databases and to Valkey.
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.api.v1.endpoints import health
from app.core.config import settings

ASKING = 60


@pytest.fixture
async def client() -> Any:
    from app.main import app

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as asking:
        yield asking


@pytest.mark.parametrize("path", ["", "ready"])
async def test_many_who_ask_at_once_share_a_check(client: Any, path: str) -> None:
    watch = create_async_engine(str(settings.DATABASE_URL), poolclass=NullPool)
    others = text(
        "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() "
        "AND pid <> pg_backend_pid()"
    )
    async with watch.connect() as connection:
        before = most = await connection.scalar(others)
        asked = [asyncio.create_task(client.get(f"/api/v1/health/{path}")) for _ in range(ASKING)]
        while not all(task.done() for task in asked):
            most = max(most, await connection.scalar(others))
            await connection.rollback()
        answers = [task.result() for task in asked]
    await watch.dispose()
    assert {a.status_code for a in answers} == {200}, answers[0].text
    # The check of this database, and what the test's own log database shares with it.
    assert most - before <= 3, f"{most - before} connections for {ASKING} who asked"


@pytest.mark.parametrize("path", ["", "ready"])
async def test_the_answer_is_not_an_old_one(
    client: Any, path: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It is kept for a second, a bad one as well, and each caller gets it whole."""

    async def _gone(*_args: Any, **_kwargs: Any) -> None:
        raise ConnectionRefusedError

    async def _is_gone(_session: Any) -> health.ComponentHealth:
        return health.ComponentHealth(status=health.HealthStatus.UNHEALTHY)

    async def _said() -> str:
        answer = await client.get(f"/api/v1/health/{path}")
        assert answer.headers.get_list("x-request-id") == [answer.headers["x-request-id"]]
        return str(answer.json()["status"])

    good = await _said()
    monkeypatch.setattr(health, "_probe_db_engine", _gone)
    monkeypatch.setattr(health, "check_database", _is_gone)
    assert await _said() == good
    monkeypatch.setattr(health, "ANSWER_KEPT_SECONDS", 0)
    assert await _said() in ("not_ready", "unhealthy")
    monkeypatch.setattr(health, "ANSWER_KEPT_SECONDS", 60)
    assert await _said() in ("not_ready", "unhealthy")
