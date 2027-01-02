# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""TrueNAS takes 20 logins in a minute and refuses the rest of that minute (E1877).

Every step on a backup file logs in anew. On a real 25.10.8 the seventh backup of the same
minute failed, a scheduled one was tried again on its next day only, and a poll that fell
into that minute called a healthy appliance unreachable.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from app.adapters.truenas import adapter as module
from app.adapters.truenas.adapter import TrueNASAdapter
from app.adapters.truenas.client import TrueNASAPIError, TrueNASLoginLimitError
from app.adapters.truenas.constants import LOGIN_WINDOW_WAIT_SEC
from app.adapters.truenas.ws_client import TrueNASWSClient
from app.core.device_breaker import controller_breaker, controller_key
from app.db.models import ControllerStatus
from app.tasks import sync
from tests.tasks.test_controller_health_recovery import _row, env  # noqa: F401

#: As lab VM 1055 answered the 21st login.
REFUSED = TrueNASAPIError(
    "TrueNAS WS auth.login_ex error: [EBUSY] Rate Limit Exceeded",
    status_code=-32001,
    errname="EBUSY",
    reason="[EBUSY] Rate Limit Exceeded",
)


class _Appliance:
    """Refuses ``refusals`` logins; the clock moves with each sleep and each refusal."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, *, refusals: int) -> None:
        self.now = 1000.0
        self.refusals, self.asked = refusals, 0
        appliance = self

        async def _call(_client: Any, method: str, _params: list[Any]) -> Any:
            assert method == "auth.login_ex"
            appliance.asked += 1
            if appliance.asked <= appliance.refusals:
                appliance.now += 5
                raise REFUSED
            return {"response_type": "SUCCESS"}

        async def connect(client: Any) -> None:
            await client._authenticate()

        async def sleep(seconds: float) -> None:
            appliance.now += seconds

        monkeypatch.setattr(TrueNASWSClient, "_call", _call)
        monkeypatch.setattr(TrueNASWSClient, "connect", connect)
        monkeypatch.setattr(module, "time", SimpleNamespace(monotonic=lambda: self.now))
        monkeypatch.setattr(module, "asyncio", SimpleNamespace(sleep=sleep))


def _adapter(patience: float = 0.0) -> TrueNASAdapter:
    adapter = TrueNASAdapter(host="nas.lab", username="u", password="1-key", verify_ssl=False)
    adapter.login_patience = patience
    return adapter


async def test_a_backup_waits_for_the_next_minute(monkeypatch) -> None:
    nas = _Appliance(monkeypatch, refusals=7)
    assert await _adapter(LOGIN_WINDOW_WAIT_SEC).connect() is True
    assert nas.asked == 8


async def test_a_backup_does_not_wait_for_good(monkeypatch) -> None:
    nas = _Appliance(monkeypatch, refusals=10_000)
    with pytest.raises(TrueNASLoginLimitError):
        await _adapter(LOGIN_WINDOW_WAIT_SEC).connect()
    assert LOGIN_WINDOW_WAIT_SEC - 15 < nas.now - 1000 <= LOGIN_WINDOW_WAIT_SEC + 5


async def test_all_others_are_told_at_once_and_in_words(monkeypatch) -> None:
    """A page, and a poll: that one holds the appliance's turn while it asks."""
    nas = _Appliance(monkeypatch, refusals=1)
    with pytest.raises(TrueNASLoginLimitError) as refused:
        await _adapter().connect()
    assert nas.asked == 1
    assert "20 logins in a minute" in refused.value.refusal_words
    assert "EBUSY" not in str(refused.value)


@pytest.mark.parametrize(
    ("errname", "text"),
    [("EFAULT", "the middleware is starting"), ("EBUSY", "expected authentication mechanism")],
)
async def test_another_refusal_of_the_login_is_not_taken_for_it(monkeypatch, errname, text) -> None:
    async def _call(_method: str, _params: list[Any]) -> Any:
        raise TrueNASAPIError(f"[{errname}] {text}", errname=errname)

    client = TrueNASWSClient(host="nas.lab", username="u", password="1-key")
    monkeypatch.setattr(client, "_call", _call)
    with pytest.raises(TrueNASAPIError) as failed:
        await client._authenticate()
    assert not isinstance(failed.value, TrueNASLoginLimitError)


async def test_the_next_good_check_takes_the_words_away(monkeypatch, env) -> None:  # noqa: F811
    """"Sync now" of a connected appliance stored them, and nothing took them away (E1881)."""
    _Appliance(monkeypatch, refusals=0)
    row = _row(ControllerStatus.CONNECTED, name="nas")
    row.controller_type = "truenas"
    row.last_error = f"Connection failed. {TrueNASLoginLimitError()}"
    env([(row, lambda _world: _adapter())])
    await sync._check_controller_health()
    assert (row.status, row.last_error) == (ControllerStatus.CONNECTED, None)


@pytest.mark.parametrize("before", [ControllerStatus.CONNECTED, ControllerStatus.UNREACHABLE])
async def test_the_health_check_learns_nothing(monkeypatch, env, before) -> None:  # noqa: F811
    nas = _Appliance(monkeypatch, refusals=10_000)
    given_back: list[object] = []
    monkeypatch.setattr(sync, "_free_probe_window", given_back.append)
    told: list[str] = []

    async def _publish(event_type: Any, **_kw: Any) -> None:
        told.append(str(event_type))

    monkeypatch.setattr(sync, "publish_controller_event", _publish, raising=False)
    row = _row(before, name="nas")
    row.controller_type = "truenas"
    env([(row, lambda _world: _adapter())])
    controller_breaker.record_failure(controller_key(row.id), "no answer")

    result = await sync._check_controller_health()

    assert nas.asked == 1
    assert controller_breaker.status(controller_key(row.id)) == {}  # it answered (E1885)
    assert row.status == before
    assert (result["checked"], result["unreachable"], result["skipped"]) == (0, 0, 1)
    assert given_back == [row.id]  # so the next run asks again
    assert told == []
