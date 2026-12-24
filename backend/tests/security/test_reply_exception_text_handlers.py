# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The adapter error handlers show an error's text only through ``reply_text`` (SORT N6).

Every adapter error that reaches the app-level handlers answered with ``str(exc)``
as its ``message``: a connection error quoting the controller's URL with a login
reached the caller. The confirmation-required answer keeps its own fixed text, which
the confirm dialog shows.
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from app.adapters.exceptions import (
    AdapterConfirmationRequiredError,
    AdapterConnectionError,
    AdapterError,
)
from app.core.middleware import setup_exception_handlers
from app.core.url_secrets import REPLY_TEXT_HIDDEN
from app.services.adapter_preflight_common import confirmation_required

_LOGIN_URL = "https://root:hunter2@10.0.0.5:8006/api2/json"
_CONFIRM = (
    "Deleting the custom certificate is irreversible, resubmit with confirmed=true to proceed."
)


def _app(error: Exception) -> FastAPI:
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/boom")
    async def boom() -> None:
        raise error

    return app


async def _message(error: Exception) -> tuple[int, str]:
    transport = ASGITransport(app=_app(error), raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/boom")
    return response.status_code, response.json()["error"]["message"]


async def test_a_connection_error_with_a_login_is_hidden() -> None:
    status, message = await _message(AdapterConnectionError(f"Cannot connect to {_LOGIN_URL}"))

    assert status == 502
    assert "hunter2" not in message
    assert message == REPLY_TEXT_HIDDEN


async def test_a_plain_adapter_error_stays_readable() -> None:
    status, message = await _message(AdapterError("Proxmox answered 500: no such VM"))

    assert status == 502
    assert message == "Proxmox answered 500: no such VM"


async def test_the_confirmation_text_is_kept() -> None:
    status, message = await _message(AdapterConfirmationRequiredError(_CONFIRM))

    assert status == 409
    assert message == _CONFIRM


async def _question(error: Exception) -> dict[str, Any]:
    transport = ASGITransport(app=_app(error), raise_app_exceptions=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        reply = (await client.get("/boom")).json()["error"]
    assert (reply["code"], reply["type"]) == (409, "confirmation_required")
    return reply


@pytest.mark.parametrize("ask", [confirmation_required, AdapterConfirmationRequiredError])
@pytest.mark.parametrize("name", ["confirmed", "confirm_cut_off", "confirm_public_host"])
async def test_a_question_names_the_parameter_that_answers_it(ask: Any, name: str) -> None:
    """E1001: a service's question and an adapter's are answered alike."""
    assert (await _question(ask(_CONFIRM, confirm_with=name)))["confirm_with"] == name


@pytest.mark.parametrize("ask", [confirmation_required, AdapterConfirmationRequiredError])
async def test_a_question_without_a_parameter_names_none(ask: Any) -> None:
    """E1001: where no single parameter answers (an agent task's own data does), the field
    is left out: with a wrong name the page would send an answer nobody reads."""
    assert "confirm_with" not in await _question(ask(_CONFIRM))
