# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A UniFi console that takes no more logins for now (HTTP 429) is no refused login (E1535).

It was recorded as one: FreeSDN waited 15 minutes, doubling, and said that the
credentials were refused, when the console only counts logins per minute. The wait is
short now, is kept apart from the refusals, and every process keeps to it.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from app.adapters.exceptions import AdapterRateLimitError
from app.adapters.io_policy import is_device_failure
from app.adapters.unifi.client import UniFiClient
from app.adapters.unifi.exceptions import UniFiAPIError, UniFiAuthError
from app.core import login_backoff as backoff_module
from app.core.login_backoff import LoginBackoff
from app.core.url_secrets import reply_text


class Console:
    """What a console answers to a login, and the logins it got."""

    def __init__(self) -> None:
        self.status = 429
        self.headers: dict[str, str] = {}
        self.delay = 0.0
        self.logins = 0
        self.expired = False

    async def answer(self, request: httpx.Request) -> httpx.Response:
        if not request.url.path.endswith("/login"):
            return httpx.Response(401 if self.expired else 200, json={"data": []})
        self.logins += 1
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.status == 200:
            return httpx.Response(200, json={"unique_id": "u1"})
        return httpx.Response(self.status, json={}, headers=self.headers)

    async def client(self) -> UniFiClient:
        made = UniFiClient(
            host="192.0.2.35",
            username="admin",
            password="right",
            port=443,
            site="default",
            verify_ssl=False,
            is_unifi_os=True,
        )
        await made._client.aclose()
        made._client = httpx.AsyncClient(
            base_url=made.base_url, transport=httpx.MockTransport(self.answer)
        )
        return made

    async def login(self, *, force: bool = False) -> str:
        """Log a new client in: "" when it worked, else what the error says."""
        client = await self.client()
        try:
            await client.login(force=force)
        except UniFiAPIError as exc:
            assert isinstance(exc, AdapterRateLimitError) and exc.status_code == 429
            assert not is_device_failure(exc)  # it answered: the pollers do not pause it
            return str(exc)
        return ""


@pytest.fixture
def now(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    clock = [1_000_000.0]
    monkeypatch.setattr(backoff_module.login_backoff, "_clock", lambda: clock[0])
    return clock


async def _wait_until_tried(console: Console, now: list[float]) -> int:
    """How long no login goes out, in steps of ten seconds."""
    begun, sent = now[0], console.logins
    while console.logins == sent:
        now[0] += 10
        assert now[0] - begun < 7200
        await console.login()
    return int(now[0] - begun)


async def test_the_wait_is_short_and_says_why(now: list[float]) -> None:
    console = Console()
    for said in (await console.login(), await console.login()):
        assert "allows only a few logins per minute" in said and "in 60 s" in said
        assert "The credentials are not the cause" in said
        assert "nothing that needed this login was sent" in said
        assert reply_text(said) == said  # a page shows it whole
    assert console.logins == 1

    now[0] += 59
    assert "in 1 s" in await console.login() and console.logins == 1
    now[0] += 2
    console.status = 200
    assert await console.login() == "" and console.logins == 2


async def test_each_429_in_a_row_doubles_the_wait_up_to_15_minutes(now: list[float]) -> None:
    console = Console()
    await console.login()
    waits = [await _wait_until_tried(console, now) for _ in range(6)]
    assert waits == [60, 120, 240, 480, 900, 900]

    now[0] += 900
    console.status = 200
    assert await console.login() == ""
    console.status = 429
    await console.login()
    assert await _wait_until_tried(console, now) == 60  # a login that worked ends the row


@pytest.mark.parametrize(
    ("header", "seconds"), [("120", 120), ("3", 10), ("86400", 900), ("soon", 60), ("nan", 60)]
)
async def test_the_console_may_name_the_wait(now: list[float], header: str, seconds: int) -> None:
    console = Console()
    console.headers = {"Retry-After": header}
    await console.login()
    assert await _wait_until_tried(console, now) == seconds


async def test_it_is_not_counted_as_a_refused_login(now: list[float]) -> None:
    console = Console()
    for _ in range(3):
        await console.login()
        now[0] += 900
    console.status = 401
    for refusals, minutes in ((1, 16), (2, 31)):
        with pytest.raises(UniFiAuthError, match="credentials rejected"):
            await (await console.client()).login()
        with pytest.raises(UniFiAuthError) as waiting:
            await (await console.client()).login()
        assert f"refused {refusals} time(s) in a row" in str(waiting.value)
        assert f"for {minutes} min" in str(waiting.value)
        now[0] += (minutes - 1) * 60


async def test_an_operators_test_tries_at_once_and_its_429_counts(now: list[float]) -> None:
    console = Console()
    await console.login()
    now[0] += 30
    assert "in 120 s" in (said := await console.login(force=True)) or "in 2 min" in said
    assert console.logins == 2
    assert await _wait_until_tried(console, now) == 120


async def test_another_process_keeps_to_the_wait(
    monkeypatch: pytest.MonkeyPatch, _login_backoff_in_memory: Any
) -> None:
    console = Console()
    await console.login()
    elsewhere = LoginBackoff(redis_factory=lambda: _login_backoff_in_memory)
    monkeypatch.setattr(backoff_module, "login_backoff", elsewhere)
    assert "allows only a few logins per minute" in await console.login()
    assert console.logins == 1


async def test_logins_that_wait_for_the_first_one_send_nothing_after_its_429() -> None:
    console = Console()
    console.delay = 0.2
    said = await asyncio.gather(*(console.login() for _ in range(3)))
    assert all("allows only a few logins per minute" in text for text in said), said
    assert console.logins == 1


async def test_a_store_that_does_not_answer_blocks_no_login(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken() -> Any:
        raise ConnectionError("no Valkey")

    monkeypatch.setattr(backoff_module.login_backoff, "_redis_factory", broken)
    console = Console()
    said = await console.login()
    assert "allows only a few logins per minute" in said
    assert "tried in" not in said  # no wait is kept, so none is promised
    console.status = 200
    assert await console.login() == "" and console.logins == 2


async def test_requests_of_one_expired_session_all_name_the_limit() -> None:
    """The ones that waited for the first one's login said that it did not take, which the
    pages show as wrong credentials."""
    console = Console()
    console.status = 200
    client = await console.client()
    await client.login()
    console.status, console.expired, console.delay = 429, True, 0.1

    failed = await asyncio.gather(
        *(client._request("GET", "/stat/device") for _ in range(3)), return_exceptions=True
    )

    assert all(isinstance(exc, AdapterRateLimitError) for exc in failed), failed
    assert console.logins == 2


def _shown_by(page: str) -> Callable[[Exception], str]:
    from app.api.v1.endpoints.controllers import _build_error_hint
    from app.core.controller_diagnostics import public_controller_error
    from app.core.tls_errors import failure_name

    return {
        "connection test": _build_error_hint,
        # The health check stores the class and the text; the page shows a fixed sentence.
        "controller": lambda exc: str(public_controller_error(f"{type(exc).__name__}: {exc}")),
        "distribute": failure_name,
    }[page]


@pytest.mark.parametrize("page", ["connection test", "controller", "distribute"])
async def test_the_pages_that_show_no_error_text_show_this_reason(page: str) -> None:
    with pytest.raises(UniFiAPIError) as raised:
        await (await Console().client()).login()
    shown = _shown_by(page)(raised.value)
    assert "allows only a few logins per minute" in shown
    assert "The credentials are not the cause" in shown
    assert "192.0.2.35" not in shown and reply_text(shown) == shown
