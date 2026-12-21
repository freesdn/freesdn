"""The UniFi alarm read on Network 11, where alarms live in the System Log (lab 11.1.61,
2026-12-15): ``/list/alarm`` answers ``api.err.InvalidObject`` there, so the read asks the
System Log's Critical list, a POST query. That POST is a read: it goes out in read-only
mode, is not counted as a device write, and is replayed after a re-login; every other POST
stays a write."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import httpx
import pytest

from app.adapters.unifi.client import UniFiClient
from app.adapters.unifi.exceptions import (
    AdapterReadOnlyError,
    UniFiAPIError,
    UniFiUnsettledAuthError,
    UniFiUnsettledWriteError,
)

_GATE = "app.adapters.unifi.client._is_adapter_read_only"
_COUNT = "app.adapters.unifi.client.count_device_write"
_INVALID = httpx.Response(400, json={"meta": {"rc": "error", "msg": "api.err.InvalidObject"}})
_ROW = {"id": "a1", "key": "EVT_AP_Lost_Contact", "severity": "CRITICAL", "timestamp": 1}
_CRITICAL_URL = "/proxy/network/v2/api/site/default/system-log/critical"


def _client(*, is_unifi_os: bool = True) -> UniFiClient:
    client = UniFiClient(
        host="192.0.2.1",
        username="admin",
        password="x",
        port=8443,
        site="default",
        verify_ssl=False,
        is_unifi_os=is_unifi_os,
    )
    client._authenticated = True
    client._csrf_token = "csrf-test-token"
    return client


def _answers(client: UniFiClient, *responses: httpx.Response) -> AsyncMock:
    mock = AsyncMock(side_effect=list(responses))
    client._client.request = mock  # type: ignore[method-assign]
    return mock


async def _counted(send):  # stands in for count_device_write
    return await send


@pytest.fixture
def read_only():
    with patch(_GATE, lambda: True):
        yield


async def test_network_11_reads_its_alarms_from_the_system_log(read_only):
    client = _client()
    mock = _answers(client, _INVALID, httpx.Response(200, json=[_ROW]))
    counter = AsyncMock(side_effect=_counted)
    try:
        with patch(_COUNT, counter):
            result = await client.get_alerts(limit=25)
    finally:
        await client._client.aclose()

    assert result["data"] == [_ROW]
    (m1, u1), (m2, u2) = [c.args[:2] for c in mock.await_args_list]
    assert (m1, u1) == ("GET", "/proxy/network/api/s/default/list/alarm?_limit=25")
    assert (m2, u2) == ("POST", _CRITICAL_URL)
    body = mock.await_args_list[1].kwargs["json"]
    assert body["pageSize"] == 25 and body["pageNumber"] == 0
    assert body["timestampTo"] - body["timestampFrom"] == 30 * 86_400_000
    counter.assert_not_awaited()  # a read, not a device write


async def test_a_paged_system_log_answer_gives_its_rows(read_only):
    client = _client()
    page = {"data": [_ROW], "page_number": 0, "total_element_count": 1, "total_page_count": 1}
    _answers(client, _INVALID, httpx.Response(200, json=page))
    try:
        result = await client.get_alerts()
    finally:
        await client._client.aclose()
    assert result["data"] == [_ROW]


async def test_an_unexpected_system_log_answer_is_an_error_not_an_empty_list(read_only):
    client = _client()
    _answers(client, _INVALID, httpx.Response(200, json={"items": "?"}))
    try:
        with pytest.raises(UniFiAPIError):
            await client.get_alerts()
    finally:
        await client._client.aclose()


async def test_network_10_keeps_its_alarm_list():
    client = _client()
    mock = _answers(client, httpx.Response(200, json={"meta": {"rc": "ok"}, "data": [_ROW]}))
    try:
        result = await client.get_alerts()
    finally:
        await client._client.aclose()
    assert result["data"] == [_ROW] and mock.await_count == 1


async def test_a_classic_controller_reads_stat_alarm():
    client = _client(is_unifi_os=False)
    mock = _answers(client, httpx.Response(200, json={"meta": {"rc": "ok"}, "data": []}))
    try:
        await client.get_alerts(limit=5)
    finally:
        await client._client.aclose()
    assert mock.await_args.args[1].endswith("/api/s/default/stat/alarm?_limit=5")


async def test_any_other_post_is_still_a_write_in_read_only_mode(read_only):
    client = _client()
    mock = _answers(client, httpx.Response(200, json=[]))
    try:
        for path in (
            "/firewall-policies",
            "/system-log/critical/x",
            "/system-log",
            "/system-log/all",  # no alarm read asks for it
        ):
            with pytest.raises(AdapterReadOnlyError):
                await client._request("POST", path, lane="v2", json={})
        with pytest.raises(AdapterReadOnlyError):  # the v1 lane is never a query
            await client._request("POST", "/system-log/critical", json={})
    finally:
        await client._client.aclose()
    mock.assert_not_awaited()


async def test_the_query_is_replayed_after_a_re_login(read_only):
    client = _client()
    mock = _answers(client, httpx.Response(401), httpx.Response(200, json=[_ROW]))
    client._do_login = AsyncMock()  # type: ignore[method-assign]
    try:
        result = await client._request("POST", "/system-log/critical", lane="v2", json={})
    finally:
        await client._client.aclose()
    assert result["data"] == [_ROW] and mock.await_count == 2


async def test_a_write_is_not_replayed_after_a_re_login():
    client = _client()
    _answers(client, httpx.Response(401), httpx.Response(200, json=[]))
    client._do_login = AsyncMock()  # type: ignore[method-assign]
    try:
        with patch(_GATE, lambda: False), pytest.raises(UniFiUnsettledAuthError):
            await client._request("POST", "/firewall-policies", lane="v2", json={})
    finally:
        await client._client.aclose()


async def test_a_server_error_on_the_query_is_a_read_error(read_only):
    client = _client()
    _answers(client, httpx.Response(500, json={}))
    try:
        with pytest.raises(UniFiAPIError) as exc:
            await client._request("POST", "/system-log/critical", lane="v2", json={})
    finally:
        await client._client.aclose()
    assert not isinstance(exc.value, UniFiUnsettledWriteError)
