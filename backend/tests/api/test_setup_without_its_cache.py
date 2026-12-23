# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The first setup page says that the cache is down (E297).

The client's own connection error derives from none of the built-in ones the check
caught, so the page that is there to report it answered 500.
"""

from __future__ import annotations

from typing import Any

import pytest
from redis.exceptions import AuthenticationError, ConnectionError, TimeoutError

from app.setup.service import SetupService


@pytest.mark.parametrize("error", [ConnectionError, TimeoutError, AuthenticationError])
async def test_a_cache_that_does_not_answer_is_reported(
    monkeypatch: pytest.MonkeyPatch, db_session, error: type[Exception]
) -> None:
    class Down:
        async def info(self, *_a: Any) -> None:
            raise error("not there")

    monkeypatch.setattr("app.core.redis_client.get_async_redis", Down)

    welcome = await SetupService(db_session).check_system_requirements()

    cache = next(row for row in welcome.requirements if row.name in ("Valkey", "Redis"))
    assert (cache.actual, cache.passed) == ("Connection failed", False)
