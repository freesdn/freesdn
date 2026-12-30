# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 FreeSDN
"""UniFi's own no reaches the person who applied the change (E1631).

Lab Network 11.1.61, 2026-12-29: a new Wi-Fi network without an access point group, a new
WLAN group and a new traffic rule were refused. The page said "UniFiAPIError" twice, and of
the traffic rule (HTTP 501) that it may already have taken effect.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from fastapi import HTTPException

from app.adapters.unifi.adapter import UniFiAdapter
from app.adapters.unifi.exceptions import UniFiAPIError
from app.core.login_backoff import LOGIN_LIMIT_WORDS
from app.models.staging import AdapterPendingChange
from app.services import adapter_staging
from tests.services.gateway.test_staging_security import _make_change, _make_session

_PSK = "fsdn-test-psk-1"
_WLAN = {"name": "guests", "security": "wpapsk", "x_passphrase": _PSK}


def _console(*answers: httpx.Response) -> tuple[UniFiAdapter, AsyncMock]:
    adapter = UniFiAdapter(
        host="192.0.2.1", username="admin", password="x", verify_ssl=False, is_unifi_os=True
    )
    adapter._verify_site_owned = AsyncMock()  # type: ignore[method-assign]
    adapter._api._authenticated = True
    adapter._api._csrf_token = "csrf-test"
    asked = AsyncMock(side_effect=list(answers))
    adapter._api._client.request = asked  # type: ignore[method-assign]
    return adapter, asked


def _no(status: int, code: str) -> httpx.Response:
    return httpx.Response(status, json={"meta": {"rc": "error", "msg": code}, "data": []})


@pytest.fixture(autouse=True)
def _writes_allowed() -> Any:
    with (
        patch("app.adapters.unifi.adapter._is_adapter_read_only", lambda: False),
        patch("app.adapters.unifi.client._is_adapter_read_only", lambda: False),
        patch.object(
            adapter_staging.AdapterStagingService, "is_read_only", staticmethod(lambda: False)
        ),
    ):
        yield


async def _applied(write: Any) -> tuple[AdapterPendingChange, HTTPException]:
    change, session = _make_change(status="pending"), _make_session()
    session.execute.return_value = MagicMock(scalar_one_or_none=MagicMock(return_value=change))

    async def _applier(_change: Any) -> Any:
        return await write()

    with pytest.raises(HTTPException) as said:
        await adapter_staging.AdapterStagingService(session).apply_change(
            change.id, force=True, applier=_applier
        )
    return change, said.value


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        (_no(400, "api.err.ApGroupMissing"), "the console's answer: api.err.ApGroupMissing"),
        (_no(400, "api.err.InvalidObject"), "this version of UniFi Network does not take it"),
        (_no(200, "api.err.NoPermission"), "api.err.NoPermission"),
        (
            httpx.Response(400, json={"code": "api.err.NameTaken", "message": f"{_PSK} is bad"}),
            "api.err.NameTaken",
        ),
        (httpx.Response(501), "does not offer it; nothing was changed"),
    ],
    ids=["code", "gone kind", "code at 200", "v2 code", "501"],
)
async def test_the_page_says_why_the_console_refused(answer: httpx.Response, says: str) -> None:
    adapter, _ = _console(answer)

    change, said = await _applied(
        lambda: adapter.create_wlan_group("default", {"name": "g"}, force=True)
    )

    assert change.status == "failed"  # refused, never "may already have taken effect"
    assert says in change.failure_reason
    assert says in str(said.detail) and "rejected the change" in str(said.detail)
    assert "UniFiAPIError" not in str(said.detail) and _PSK not in str(said.detail)


async def test_a_login_the_console_held_back_is_said_in_words() -> None:
    """E1692, lab 12-29: a new VLAN failed with "UniFiRateLimitError" and nothing else."""
    from app.adapters.unifi.exceptions import UniFiRateLimitError

    async def _write() -> Any:
        raise UniFiRateLimitError(f"UniFi login to https://192.0.2.1: {LOGIN_LIMIT_WORDS} 30 s")

    change, said = await _applied(_write)

    assert change.status == "failed" and change.failure_reason == LOGIN_LIMIT_WORDS
    assert LOGIN_LIMIT_WORDS in str(said.detail)
    assert "192.0.2.1" not in str(said.detail) and "UniFiRateLimitError" not in str(said.detail)


async def test_a_429_without_those_words_keeps_its_name() -> None:
    from app.adapters.unifi.exceptions import UniFiRateLimitError

    async def _write() -> Any:
        raise UniFiRateLimitError("UniFi login HTTP 429")

    change, _said = await _applied(_write)

    assert change.failure_reason == "UniFiRateLimitError"


async def test_free_text_of_the_console_is_not_repeated() -> None:
    """It can quote what was sent, a password too."""
    adapter, _ = _console(httpx.Response(400, json={"message": f"x_passphrase {_PSK} too short"}))
    change, said = await _applied(
        lambda: adapter.create_wlan_group("default", {"name": "g"}, force=True)
    )
    assert change.failure_reason == "UniFiAPIError"
    assert _PSK not in str(said.detail)


async def test_a_501_does_not_close_the_console() -> None:
    adapter, asked = _console(*[httpx.Response(501)] * 12, httpx.Response(200, json=[]))
    for _ in range(12):
        with pytest.raises(UniFiAPIError):
            await adapter._api.get_traffic_rules()
    assert (await adapter._api.get_traffic_rules())["data"] == []
    assert asked.await_count == 13


async def test_a_server_error_still_leaves_the_outcome_open() -> None:
    adapter, _ = _console(httpx.Response(500))
    change, _said = await _applied(
        lambda: adapter.create_wlan_group("default", {"name": "g"}, force=True)
    )
    assert change.status == "reconciliation_required"


_GROUPS = [
    {"_id": "g-floor", "name": "Floor 2"},
    {"_id": "g-all", "name": "All APs", "attr_hidden_id": "default"},
]


async def test_a_new_wifi_network_names_the_group_of_all_access_points() -> None:
    adapter, asked = _console(
        httpx.Response(200, json=_GROUPS),
        httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"_id": "w1"}]}),
    )
    await adapter.create_wlan("default", dict(_WLAN), force=True)
    assert asked.await_args_list[-1].kwargs["json"] == {**_WLAN, "ap_group_ids": ["g-all"]}


async def test_the_groups_the_caller_names_are_sent_as_they_are() -> None:
    adapter, asked = _console(
        httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"_id": "w1"}]})
    )
    await adapter.create_wlan("default", {**_WLAN, "ap_group_ids": ["g-floor"]}, force=True)
    assert asked.await_count == 1
    assert asked.await_args.kwargs["json"]["ap_group_ids"] == ["g-floor"]


async def test_a_console_without_access_point_groups_gets_the_network_as_given() -> None:
    adapter, asked = _console(
        httpx.Response(404),
        httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [{"_id": "w1"}]}),
    )
    await adapter.create_wlan("default", dict(_WLAN), force=True)
    assert asked.await_args_list[-1].kwargs["json"] == _WLAN
