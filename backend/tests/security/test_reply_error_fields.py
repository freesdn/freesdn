# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""An error field of a reply or a stored record holds an error's text only through
``reply_text`` (SORT N6, the dict and record forms).

Besides a raised detail, an error reached a reply as a field: an adapter result's
``error`` put into a dict or a model (``"error": result.error``), and an exception's
text stored in a record a reply reads later (``task.error_message = str(exc)``). Each
could quote a URL with a login. Each test fails on the code before the fix (the login
reached the reply) and a plain error stays readable.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest

from app.core.url_secrets import REPLY_TEXT_HIDDEN, reply_text

_LOGIN_URL = "https://root:hunter2@10.0.0.5:8006/api2/json"


def _fabric_run(error: str | None) -> Any:
    return SimpleNamespace(
        id=uuid4(),
        connection_id=uuid4(),
        source_event_type="device.offline",
        trigger_payload={},
        success=False,
        steps=[],
        error=error,
        duration_ms=12,
        created_at=datetime.now(UTC),
    )


def test_a_fabric_run_error_hides_a_login() -> None:
    from app.api.v1.endpoints.fabric import _run_dict

    shown = _run_dict(_fabric_run(f"Step 2 failed: could not reach {_LOGIN_URL}"))

    assert shown["error"] == REPLY_TEXT_HIDDEN
    assert "hunter2" not in repr(shown)


def test_a_fabric_run_error_stays_readable() -> None:
    from app.api.v1.endpoints.fabric import _run_dict

    shown = _run_dict(_fabric_run("Step 2 failed: the device timed out"))

    assert shown["error"] == "Step 2 failed: the device timed out"


def test_an_automation_execution_error_hides_a_login() -> None:
    from app.api.v1.endpoints.automation import _exec_to_dict

    record = SimpleNamespace(
        id=uuid4(),
        rule_id=uuid4(),
        rule_name="Office webhook",
        triggered_at=datetime.now(UTC),
        success=False,
        error=f"Webhook failed: POST {_LOGIN_URL} answered 500",
        duration_ms=40,
        actions_executed=[],
    )

    shown = _exec_to_dict(record)

    assert shown["error"] == REPLY_TEXT_HIDDEN


async def test_a_sample_data_failure_hides_a_login(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.setup.sample_data as sample_data

    async def _fail(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError(f"could not connect to {_LOGIN_URL}")

    monkeypatch.setattr(sample_data, "_create_extra_sites", _fail)

    reply = await sample_data.install_sample_data(AsyncMock(), uuid4(), uuid4())

    assert reply.success is False
    assert reply.error == REPLY_TEXT_HIDDEN


def test_a_hidden_text_stays_the_same_when_wrapped_again() -> None:
    # A value hidden where it is stored is wrapped again where a reply reads it.
    assert reply_text(REPLY_TEXT_HIDDEN) == REPLY_TEXT_HIDDEN
    assert reply_text(None) is None
    assert reply_text("") == ""
