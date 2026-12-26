# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E523: RATE_LIMIT_ENABLED=false lifts the API's request limit, and never the one on
signing in. It was read by the public agent downloads only."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from app.core.config import settings
from app.core.middleware import RateLimitMiddleware, setup_middleware


class _Pipeline:
    """Valkey's answers for a caller far over its limit."""

    def __getattr__(self, _name: str) -> Any:
        return lambda *_a, **_k: self

    async def execute(self) -> list[int]:
        return [0, 9999, 9999, 1, 1]


class _Valkey:
    def pipeline(self) -> _Pipeline:
        return _Pipeline()


@pytest.mark.parametrize(
    ("enabled", "path", "status"),
    [
        (True, "/api/v1/devices", 429),
        (True, "/api/v1/auth/login", 429),
        (False, "/api/v1/devices", 200),
        (False, "/api/v1/auth/login", 429),
        (False, "/api/v1/auth/sso/ldap/login", 429),
        # They take a client's secret, an agent's key and the setup code.
        (False, "/api/v1/oauth2/token", 429),
        (False, "/api/v1/agents/auth/verify", 429),
        (False, "/api/v1/setup/admin", 429),
        (False, "/api/v1/agents/", 200),
    ],
)
async def test_the_switch(monkeypatch: pytest.MonkeyPatch, enabled, path, status) -> None:
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", enabled)
    monkeypatch.setattr(RateLimitMiddleware, "_get_redis", lambda _self: _Valkey())
    app = FastAPI()

    @app.get("/{rest:path}")
    async def _answer(rest: str) -> dict[str, str]:
        return {"path": rest}

    setup_middleware(app, auth_path_prefix="/api/v1/auth/")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get(path)).status_code == status


async def test_a_slowed_down_caller_is_in_the_log_once_a_minute(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """E1221: the refusals were neither logged nor counted by path."""
    clock = [1_000_000.0]
    monkeypatch.setattr("app.core.middleware.time.time", lambda: clock[0])
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", True)
    monkeypatch.setattr(RateLimitMiddleware, "_get_redis", lambda _self: _Valkey())
    app = FastAPI()
    setup_middleware(app, auth_path_prefix="/api/v1/auth/")

    def _lines() -> list[str]:
        return [r.getMessage() for r in caplog.records if "Request limit" in r.getMessage()]

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        for _ in range(3):
            assert (await client.get("/api/v1/devices?q=private")).status_code == 429
        assert _lines() == [
            "Request limit (burst) reached by rl:ip:127.0.0.1 on /api/v1/devices",
        ]
        clock[0] += 61
        await client.get("/api/v1/devices")
        assert len(_lines()) == 2
