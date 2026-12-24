# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The health routes say so when the log database is down (E1191).

They never looked at it and said "healthy" while no metric and no event was recorded. The
rest of FreeSDN works without it, so the answer stays a 200 and readiness, which the
container's health check asks, stays "ready".
"""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace
from typing import Any

import pytest

from app.api.v1.endpoints import health
from tests.account_helpers import (
    account,
    client_from,
    fresh_address,
    organization,
    signed_in,
    use_session,
)


class _Connection:
    """A connection to a log database that is ``there``, refuses, or never answers."""

    def __init__(self, state: str) -> None:
        self._state = state

    async def __aenter__(self) -> _Connection:
        if self._state == "refuses":
            raise ConnectionRefusedError("Connect call failed ('192.0.2.44', 5432)")
        if self._state == "is frozen":
            await asyncio.sleep(30)
        return self

    async def __aexit__(self, *_exc: object) -> bool:
        return False

    async def execute(self, _statement: Any) -> None:
        return None


def _log_database(monkeypatch: pytest.MonkeyPatch, state: str | None) -> None:
    engine = state and SimpleNamespace(connect=lambda: _Connection(state))
    monkeypatch.setattr("app.db.session.readiness_logdb_engine", engine)

    async def _workers(**_kwargs: Any) -> health.ComponentHealth:
        return health.ComponentHealth(status=health.HealthStatus.HEALTHY)

    # The tests have no worker, and that alone is "degraded".
    monkeypatch.setattr(health, "check_celery", _workers)


async def _answers(db_session: Any) -> list[dict[str, Any]]:
    """The public health route and the one for administrators."""
    admin = await account(db_session, await organization(db_session), "org_admin")
    async with signed_in(admin) as client:
        answers = [await client.get(f"/api/v1/health/{path}") for path in ("", "detail")]
    assert [a.status_code for a in answers] == [200, 200], answers[1].text
    return [a.json() for a in answers]


@pytest.mark.parametrize("state", ["refuses", "is frozen"])
async def test_a_log_database_that_is_down_is_told(
    db_session: Any, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    """E1191: "healthy", with no word of it. The reason is for the administrator alone."""
    use_session(db_session, monkeypatch)
    _log_database(monkeypatch, state)
    started = time.monotonic()

    public, detail = await _answers(db_session)

    assert time.monotonic() - started < 20
    assert public["components"]["logdb"] == {"status": "degraded"}
    assert public["status"] == detail["status"] == "degraded"
    told = detail["components"]["logdb"]
    assert told["status"] == "degraded" and "does not answer" in told["error"]
    assert "192.0.2.44" not in str(detail)


@pytest.mark.parametrize(("state", "shown"), [("there", "healthy"), (None, None)])
async def test_one_that_answers_or_is_not_configured_is_no_problem(
    db_session: Any, monkeypatch: pytest.MonkeyPatch, state: str | None, shown: str | None
) -> None:
    use_session(db_session, monkeypatch)
    _log_database(monkeypatch, state)
    for answer in await _answers(db_session):
        assert answer["components"].get("logdb", {}).get("status") == shown


async def test_the_container_stays_ready_without_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """The container's health check and the load balancer ask this one."""
    _log_database(monkeypatch, "refuses")
    async with client_from(fresh_address()) as client:
        ready = await client.get("/api/v1/health/ready")
    assert ready.status_code == 200, ready.text
    assert ready.json()["checks"]["logdb"] == "unreachable"
