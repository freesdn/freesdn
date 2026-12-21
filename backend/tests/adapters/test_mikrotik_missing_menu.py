# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""MikroTik reads answer "none" only when RouterOS has no such menu.

Before 27.01, 68 reads in the RouterOS client answered ``[]`` or ``{}`` on any
HTTP error, so a router error, load shedding (408/429/503) or a permission
refusal showed on the pages as "nothing configured", and a backup delete that
could not list the files reported the file as already gone. A wrong password and
an unreachable router raised their own errors and were not affected.

RouterOS answers a menu it does not have (a version or package without it) with
400 and a ``detail`` of "no such command or directory (wireless)" or "no such
command prefix" (lab CHR 7.25.2): only that is "none" now, and the detail is kept
in the error, which an endpoint answers as 502 or the router's own 4xx.
"""

from __future__ import annotations

import inspect
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.exceptions import AdapterError
from app.adapters.mikrotik.client import MikroTikAPIError, MikroTikClient

NO_MENU = {
    "detail": "no such command or directory (wireless)",
    "error": 400,
    "message": "Bad Request",
}
NO_PREFIX = {"detail": "no such command prefix", "error": 400, "message": "Bad Request"}


def _client(status: int, body: Any) -> MikroTikClient:
    c = MikroTikClient(host="192.0.2.1", username="u", password="p", port=80, use_ssl=False)
    resp = MagicMock(status_code=status, text="x")
    resp.json.return_value = body
    http = AsyncMock()
    http.is_closed = False
    http.request = AsyncMock(return_value=resp)
    c._client = http
    return c


def _reads() -> list[str]:
    """Every read that takes no arguments (``get_*``, ``list_*``)."""
    names = []
    for name, fn in inspect.getmembers(MikroTikClient, inspect.iscoroutinefunction):
        if not name.startswith(("get_", "list_")) or name == "get":
            continue
        params = list(inspect.signature(fn).parameters.values())[1:]
        if all(
            p.default is not inspect.Parameter.empty or p.kind in (p.VAR_KEYWORD, p.VAR_POSITIONAL)
            for p in params
        ):
            names.append(name)
    return names


READS = _reads()


def test_the_sweep_sees_the_reads() -> None:
    assert len(READS) >= 80, READS
    assert {"get_wireguard_interfaces", "get_ipsec_peers", "get_capsman_manager"} <= set(READS)


@pytest.mark.parametrize("name", READS)
@pytest.mark.parametrize("status", [403, 500, 503])
async def test_a_router_error_is_never_read_as_none(name: str, status: int) -> None:
    c = _client(status, {"error": status, "message": "refused"})
    with pytest.raises(AdapterError):
        await getattr(c, name)()


@pytest.mark.parametrize("body", [NO_MENU, NO_PREFIX])
async def test_a_missing_menu_is_none(body: dict[str, Any]) -> None:
    c = _client(400, body)
    assert await c.get_wireguard_interfaces() == []
    assert await c.get_capsman_manager() == {}
    assert await c.get_bridge_vlans() == []
    with pytest.raises(MikroTikAPIError):
        await c.get_bridge_vlans(strict=True)


async def test_another_bad_request_is_not_a_missing_menu() -> None:
    c = _client(400, {"detail": "input does not match any value of interface", "error": 400})
    with pytest.raises(MikroTikAPIError) as caught:
        await c.get_wireguard_interfaces()
    assert not caught.value.missing_menu


async def test_the_error_keeps_routeros_detail_and_status() -> None:
    c = _client(400, NO_MENU)
    with pytest.raises(MikroTikAPIError) as caught:
        await c.get("/interface/wireless")
    exc = caught.value
    assert str(exc) == "Bad Request: no such command or directory (wireless)"
    assert (exc.missing_menu, exc.status_code, exc.adapter_id) == (True, 400, "mikrotik")
    assert isinstance(exc, AdapterError)


async def test_a_missing_backup_file_is_still_absent() -> None:
    c = _client(404, {"error": 404, "message": "Not Found"})
    assert await c.get_backup_metadata("nightly.backup") == {}
    # RouterOS 7.25.2 answers an unknown file name with "no such command prefix".
    c = _client(400, NO_PREFIX)
    assert await c.get_backup_metadata("nightly.backup") == {}


BAD_ADDRESS = {
    "detail": "invalid value for argument address",
    "error": 400,
    "message": "Bad Request",
}

_TOOL_RUNS = [
    ("run_ping", ("192.0.2.9",), {}),
    ("run_traceroute", ("192.0.2.9",), {}),
    ("run_bandwidth_test", ({"address": "192.0.2.9"},), {}),
    ("run_torch", ("ether1",), {}),
]


@pytest.fixture
def _writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("app.adapters.mikrotik.client._is_adapter_read_only", lambda: False)


@pytest.mark.usefixtures("_writable")
@pytest.mark.parametrize("status,body", [(400, BAD_ADDRESS), (500, {"error": 500}), (503, {})])
@pytest.mark.parametrize("method,args,kwargs", _TOOL_RUNS)
async def test_a_tool_run_reports_a_router_error(
    method: str, args: tuple, kwargs: dict, status: int, body: Any
) -> None:
    """Before 27.01 a refused ping, traceroute, torch or bandwidth test read as a run
    with no replies or traffic (a staged bandwidth test was then marked applied)."""
    c = _client(status, body)
    with pytest.raises(MikroTikAPIError) as caught:
        await getattr(c, method)(*args, force=True, **kwargs)
    assert caught.value.status_code == status


@pytest.mark.usefixtures("_writable")
async def test_the_ping_page_shows_the_routers_refusal() -> None:
    from app.adapters.mikrotik.adapter import MikroTikAdapter

    adapter = MikroTikAdapter(host="192.0.2.1", username="u", password="p", port=80)
    adapter._api = _client(400, BAD_ADDRESS)
    result = await adapter.run_ping("not-an-address")
    assert not result.success
    assert "invalid value for argument address" in (result.error or "")


@pytest.mark.usefixtures("_writable")
async def test_a_ping_with_no_reply_is_still_a_result() -> None:
    c = _client(200, [{"host": "192.0.2.9", "status": "timeout", "sent": "1", "received": "0"}])
    assert await c.run_ping("192.0.2.9", count=1, force=True) == [
        {"host": "192.0.2.9", "status": "timeout", "sent": "1", "received": "0"}
    ]


async def test_a_torch_capture_goes_through_the_clients_write_path() -> None:
    """SORT row 105: ``timeout_override`` sent the capture on the raw HTTP client, past
    the write ledger and the redirect guard. It is gone; the capture is the client's
    own POST."""
    import inspect

    assert "timeout_override" not in inspect.signature(MikroTikClient.run_torch).parameters
    c = _client(200, [])
    c.post = AsyncMock(return_value=[{"tx": 1}])  # type: ignore[method-assign]

    assert await c.run_torch("ether1", 5, force=True) == [{"tx": 1}]
    c.post.assert_awaited_once_with(
        "/tool/torch", {"interface": "ether1", "duration": "5"}, force=True
    )
    c._client.request.assert_not_awaited()  # type: ignore[union-attr]
