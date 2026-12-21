# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A write the device may have made answers 502 with type outcome_unknown (SORT row 109).

Every gateway write answered an unknown outcome as a plain 502 (or as the timeout that
stopped it), so the page could not say "it may have been made; check the device before
trying again". The error envelope now carries ``type: outcome_unknown``, whatever error
stopped the write, and its status stays 502 (the UI agent's choice: a 409 reads as
another's change).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy.exc import OperationalError

from app.adapters.base import OUTCOME_UNKNOWN, UNSETTLED_RESULT_CODES, AdapterResult
from app.adapters.exceptions import (
    AdapterError,
    AdapterOutcomeUnknownError,
    AdapterTimeoutError,
    leaves_outcome_unknown,
    mark_outcome_unknown,
)
from app.adapters.opnsense.client import FirewallKeepUnknown, OPNsenseUnsettledWriteError
from app.adapters.unifi.exceptions import UniFiUnsettledAuthError
from app.core.adapter_result import raise_for_adapter_result
from app.core.middleware import setup_exception_handlers, setup_middleware
from app.modules.firewall.service import FirewallError

_HIDDEN = "https://admin:not-shown@10.9.9.9/api"


@pytest.mark.parametrize("code", sorted(UNSETTLED_RESULT_CODES))
def test_an_unsettled_result_is_raised_as_an_unknown_outcome(code: str) -> None:
    with pytest.raises(AdapterOutcomeUnknownError, match="the answer was lost"):
        raise_for_adapter_result(AdapterResult.fail("the answer was lost", error_code=code))


def test_a_refusal_stays_a_plain_adapter_error() -> None:
    with pytest.raises(AdapterError) as exc:
        raise_for_adapter_result(AdapterResult.fail("the device said no", error_code="FAILED"))
    assert not leaves_outcome_unknown(exc.value)


def _marked(exc: BaseException) -> BaseException:
    mark_outcome_unknown(exc)
    return exc


def _client(error: BaseException) -> AsyncClient:
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/write")
    async def _write() -> Any:
        raise error

    return AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://ui.test"
    )


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (AdapterOutcomeUnknownError("the answer was lost"), "the answer was lost"),
        (OPNsenseUnsettledWriteError("OPNsense answered 503"), "OPNsense answered 503"),
        # Found by its connection-error handler first (its first base).
        (FirewallKeepUnknown("the cancel got no answer"), "the cancel got no answer"),
        (_marked(AdapterTimeoutError("timed out after sending")), "timed out after sending"),
        (_marked(AdapterError("the apply step said no")), "the apply step said no"),
        (_marked(HTTPException(504, "the load got no answer")), "the load got no answer"),
        # A transport error's own text (an address with a login) is not shown.
        (_marked(httpx.ReadTimeout(_HIDDEN)), None),
    ],
    ids=["unknown", "opnsense-5xx", "keep-unknown", "timeout", "partial", "http", "transport"],
)
async def test_a_write_the_device_may_have_made_answers_outcome_unknown(
    error: BaseException, message: str | None
) -> None:
    async with _client(error) as client:
        answer = await client.get("/write")

    assert answer.status_code == 502
    body = answer.json()["error"]
    assert (body["code"], body["type"]) == (502, "outcome_unknown")
    if message is None:
        assert "not-shown" not in answer.text and "Check the device" in body["message"]
    else:
        assert body["message"] == message


@pytest.mark.parametrize(
    ("error", "status", "kind"),
    [
        (AdapterTimeoutError("timed out"), 504, "adapter_timeout"),
        (AdapterError("the device said no"), 502, "adapter_error"),
        (HTTPException(409, "changed meanwhile"), 409, None),
        (httpx.ReadTimeout("a read"), 500, None),
    ],
    ids=["timeout", "refusal", "http", "transport"],
)
async def test_an_error_not_marked_keeps_its_answer(
    error: BaseException, status: int, kind: str | None
) -> None:
    async with _client(error) as client:
        answer = await client.get("/write")

    assert answer.status_code == status
    assert answer.json()["error"].get("type") == kind


def test_the_unknown_code_is_one_of_the_unsettled() -> None:
    assert OUTCOME_UNKNOWN in UNSETTLED_RESULT_CODES


# ── 12-18 through the middleware the API runs with ─────────────────


@pytest.mark.parametrize("how", ["transport", "runtime", "database"])
async def test_an_unknown_write_no_handler_takes_is_answered_as_one(how: str) -> None:
    """The catch-all handler runs outside UnhandledExceptionMiddleware, which answered
    an error no handler took a plain 500: a transport error staging marked, a caller's
    own RuntimeError over a lost answer, the database failing to record one."""
    app = FastAPI()

    @app.get("/write")
    async def _write() -> Any:
        lost = _marked(httpx.ReadTimeout(_HIDDEN))
        if how == "transport":
            raise lost
        try:
            raise lost
        except httpx.ReadTimeout:
            if how == "runtime":
                raise RuntimeError("an error of the caller's own")  # noqa: B904
            raise OperationalError("COMMIT", {}, ConnectionResetError(_HIDDEN))  # noqa: B904

    setup_middleware(app, enable_rate_limiting=False)
    # The transport raises whatever escapes the application: nothing does.
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://ui.test") as client:
        answer = await client.get("/write")

    assert answer.status_code == 502
    body = answer.json()["error"]
    assert (body["code"], body["type"]) == (502, "outcome_unknown")
    assert "Check the device" in body["message"] and "not-shown" not in answer.text
    assert answer.headers.get("X-Request-ID") == body["request_id"]


async def test_an_unhandled_error_over_no_unknown_write_is_still_a_500() -> None:
    app = FastAPI()

    @app.get("/write")
    async def _write() -> Any:
        try:
            raise httpx.ReadTimeout("a read")
        except httpx.ReadTimeout:
            raise RuntimeError("an error of the caller's own")  # noqa: B904

    setup_middleware(app, enable_rate_limiting=False)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://ui.test") as client:
        answer = await client.get("/write")

    assert answer.status_code == 500
    assert answer.json()["error"]["message"] == "Internal server error"


# ── 12-18 recheck: whichever handler, whatever was raised over it ───────────


async def test_an_unsettled_401_is_answered_as_an_unknown_outcome() -> None:
    """UniFi's unsettled 401 is an authentication error first: its handler answered a
    write that may have been made as adapter_authentication_error."""
    error = UniFiUnsettledAuthError("the write may have been made", adapter_id="unifi")
    async with _client(error) as client:
        answer = await client.get("/write")

    assert answer.status_code == 502
    body = answer.json()["error"]
    assert (body["type"], body["message"]) == ("outcome_unknown", "the write may have been made")


def _client_over(outer: Callable[[], BaseException], how: str) -> AsyncClient:
    """A route whose write left its outcome unknown, and that raises ``outer()`` over
    it: in its ``except`` (``context``), ``from`` it (``cause``) or ``from None``."""
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/write")
    async def _write() -> Any:
        try:
            raise AdapterOutcomeUnknownError(f"the answer from {_HIDDEN} was lost")
        except AdapterOutcomeUnknownError as exc:
            if how == "cause":
                raise outer() from exc
            if how == "none":
                raise outer() from None
            raise outer()  # noqa: B904 - the context is what is tested

    return AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://ui.test"
    )


@pytest.mark.parametrize("how", ["context", "cause", "none"])
@pytest.mark.parametrize(
    "outer",
    [
        lambda: HTTPException(502, "Failed to update PTZ tour"),
        lambda: FirewallError("the rule was not saved"),
        lambda: RuntimeError("an error of the caller's own"),
    ],
    ids=["http", "own-handler", "unhandled"],
)
async def test_an_error_raised_over_an_unknown_write_is_answered_as_one(
    outer: Callable[[], BaseException], how: str
) -> None:
    """A route answered a write it may have made with its own error ("Failed to update
    PTZ tour"): read as a refusal, it invited a retry of a write that was made. Neither
    that error's text nor the inner one's, which the route chose not to show, is the
    answer (12-18 the inner text can hold an address with a login)."""
    async with _client_over(outer, how) as client:
        answer = await client.get("/write")

    assert answer.status_code == 502
    body = answer.json()["error"]
    assert body["type"] == "outcome_unknown"
    assert "Check the device" in body["message"]
    assert "not-shown" not in answer.text and "Failed to update" not in answer.text


async def test_an_error_over_a_refusal_keeps_its_answer() -> None:
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/write")
    async def _write() -> Any:
        try:
            raise AdapterError("the device said no")
        except AdapterError:
            raise HTTPException(409, "refused")  # noqa: B904

    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False), base_url="http://ui.test"
    ) as client:
        answer = await client.get("/write")

    assert answer.status_code == 409
