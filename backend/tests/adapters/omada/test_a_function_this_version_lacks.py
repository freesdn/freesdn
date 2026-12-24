# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""E1166: a page of a function this Omada version does not have says so.

The adapter took the controller's -1600 for "not here"; the gateway pages ask the client
itself, and its error reached the browser as 502: "controller unreachable, check the host and
the login", of a controller that had just answered.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI

from app.adapters.omada import client as client_mod
from app.adapters.omada.exceptions import OmadaApiError, OmadaUnsupportedEndpointError
from app.core.middleware import setup_exception_handlers
from app.services.adapter_omada_system import GatewaySystemService
from tests.adapters.omada.test_lan_writes_on_6_3 import _adapter
from tests.adapters.omada.test_real_controller_semantics import (
    SITE,
    FakeOmadaController,
    _err,
    _forget_unsupported_endpoints,  # noqa: F401
    _ok,
)
from tests.adapters.omada.test_snmp_syslog_on_6_3 import SNMP, SNMP_SETTINGS, _install


async def _page(monkeypatch: pytest.MonkeyPatch, answer: httpx.Response) -> httpx.Response:
    """The site's notification settings as the browser gets them."""
    controller = FakeOmadaController()
    _install(monkeypatch, controller)  # type: ignore[arg-type]
    client = (await _adapter())._client
    monkeypatch.setattr(controller, "route", lambda *_a: answer)

    async def _context(*_args: Any) -> Any:
        return SimpleNamespace(controller_type="omada"), client, SITE

    service = GatewaySystemService.__new__(GatewaySystemService)
    monkeypatch.setattr(service, "_resolve_site_context", _context)
    app = FastAPI()
    setup_exception_handlers(app)

    @app.get("/page")
    async def page() -> Any:
        return await service.get_site_config(uuid4(), uuid4(), uuid4(), "notifications")

    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as browser:
        return await browser.get("/page")


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        (
            lambda: _err(-1600, "Unsupported request path."),
            "This version of the Omada controller does not offer this function",
        ),
        (lambda: httpx.Response(404), "does not offer this function, or what it was asked for"),
        (lambda: _err(-44119, "Pro only"), "on Omada Pro only"),
    ],
    ids=["not-served", "http-404", "pro-only"],
)
async def test_a_function_this_version_lacks_is_answered_501(
    monkeypatch: pytest.MonkeyPatch, answer: Any, says: str
) -> None:
    page = await _page(monkeypatch, answer())

    assert page.status_code == 501, page.text
    assert says in page.json()["error"]["message"]


async def test_another_failure_of_the_controller_is_still_a_502(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    page = await _page(monkeypatch, _err(-1, "General error."))

    assert page.status_code == 502, page.text


class _BehindAProxy(FakeOmadaController):
    """A controller with SNMP settings; its proxy answers 404 while it is down, and, with
    ``hides_the_login``, to a session the controller no longer knows."""

    down = hides_the_login = False

    async def handler(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            return httpx.Response(404, text="Not Found")
        answer = await super().handler(request)
        if self.hides_the_login and answer.status_code == 302:
            return httpx.Response(404, text="Not Found")
        return answer

    def route(self, path: str, params: httpx.QueryParams) -> httpx.Response:
        return _ok(dict(SNMP_SETTINGS)) if path == SNMP else super().route(path, params)


async def test_a_proxys_404_while_the_controller_is_down_is_not_remembered(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1166, review: the page said that this version has no SNMP settings, and went on
    saying so after the controller was back, until FreeSDN was started again."""
    controller = _BehindAProxy()
    _install(monkeypatch, controller)  # type: ignore[arg-type]
    client = (await _adapter())._client

    controller.down = True
    with pytest.raises(OmadaApiError, match="HTTP error 404") as failed:
        await client.get_snmp_config(SITE, fresh=True)
    assert not isinstance(failed.value, OmadaUnsupportedEndpointError)

    controller.down = False
    assert await client.get_snmp_config(SITE, fresh=True) == SNMP_SETTINGS


async def test_a_404_of_a_controller_that_is_up_is_asked_again_the_next_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E1166, review: only the controller's own -1600 says that a path is not served."""
    controller = _BehindAProxy()
    _install(monkeypatch, controller)  # type: ignore[arg-type]
    client = (await _adapter())._client

    with monkeypatch.context() as patched:
        patched.setattr(controller, "route", lambda *_a: httpx.Response(404))
        with pytest.raises(OmadaUnsupportedEndpointError):
            await client.get_snmp_config(SITE, fresh=True)
    assert client_mod._UNSUPPORTED_ENDPOINTS == {}

    assert await client.get_snmp_config(SITE, fresh=True) == SNMP_SETTINGS


async def test_a_404_to_an_ended_session_logs_in_again(monkeypatch: pytest.MonkeyPatch) -> None:
    controller = _BehindAProxy()
    controller.hides_the_login = True
    _install(monkeypatch, controller)  # type: ignore[arg-type]
    client = (await _adapter())._client
    client.config.max_retries = 3  # as in the product; the replay is one of them
    controller.end_all_sessions()

    assert await client.get_snmp_config(SITE, fresh=True) == SNMP_SETTINGS
