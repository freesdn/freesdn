# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""OPNsense service start, stop and restart.

OPNsense's core service API answers ``{"result": "ok"}`` to any name, so a
service the box does not have was reported as started or stopped (lab 26.7,
``/api/core/service/stop/fsdnbogus``). FreeSDN now looks the name up in the
service list first: a 404 if the box has no such service. It also refused
nothing: Stop reached services OPNsense marks ``locked`` (pf, webgui, configd,
...), for which OPNsense's own GUI offers only Restart, and stopping pf or webgui
switches the firewall off or cuts off the API FreeSDN uses. Stopping one is now
a 409; restarting it is still allowed, as in OPNsense's GUI.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from app.adapters.exceptions import AdapterReadOnlyError, AdapterUnreadableWriteError
from app.adapters.opnsense import client as client_module
from app.adapters.opnsense.adapter import OPNsenseAdapter
from app.adapters.opnsense.client import (
    OPNsenseAPIError,
    OPNsenseClient,
    OPNsenseNotFoundError,
    ServiceLockedError,
)

SEARCH = "/api/core/service/search"


def _row(name: str, locked: int, description: str, sid: str | None = None) -> dict[str, Any]:
    return {
        "id": sid or name,
        "locked": locked,
        "running": 1,
        "description": description,
        "name": name,
    }


# The lab box's list (26.7, 2026-12-05), plus a two-instance service.
SERVICES = {
    "rows": [
        _row("configd", 1, "Configd"),
        _row("cron", 0, "Cron"),
        _row("dnsmasq", 0, "Dnsmasq DNS/DHCP"),
        _row("login", 1, "Users and Groups"),
        _row("openssh", 0, "Secure Shell"),
        _row("pf", 1, "Packet Filter"),
        _row("routing", 1, "System routing"),
        _row("sysctl", 1, "System tunables"),
        _row("unbound", 0, "Unbound"),
        _row("webgui", 1, "Web GUI"),
        _row("openvpn", 0, "OpenVPN server", sid="openvpn/1"),
        _row("openvpn", 0, "OpenVPN client", sid="openvpn/2"),
    ],
    "rowCount": 12,
    "total": 12,
    "current": 1,
}


@pytest.fixture
def writable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: False)


def _client(calls: list[tuple[str, str]], services: Any = SERVICES) -> OPNsenseClient:
    def respond(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == SEARCH:
            return httpx.Response(200, json=services)
        return httpx.Response(200, json={"result": "ok"})

    client = OPNsenseClient("192.0.2.1", "owned", "synthetic", verify_ssl=True)
    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(respond)
    )
    return client


def _adapter(client: OPNsenseClient) -> OPNsenseAdapter:
    adapter = OPNsenseAdapter(
        host="192.0.2.1",
        username="owned",
        password="synthetic",
        verify_ssl=True,
        direct_write_force=True,
    )
    adapter._api = client
    return adapter


@pytest.mark.parametrize("action", ["start", "stop", "restart"])
async def test_a_service_the_box_does_not_have_is_not_reported_done(
    writable: None, action: str
) -> None:
    calls: list[tuple[str, str]] = []
    with pytest.raises(OPNsenseNotFoundError) as caught:
        await getattr(_client(calls), f"{action}_service")("fsdnbogus", force=True)
    assert "no service named 'fsdnbogus'" in str(caught.value)
    assert calls == [("GET", SEARCH)]  # nothing was sent to act on


@pytest.mark.parametrize("action", ["start", "stop", "restart"])
async def test_a_service_the_box_has_is_acted_on_as_before(writable: None, action: str) -> None:
    calls: list[tuple[str, str]] = []
    answer = await getattr(_client(calls), f"{action}_service")("unbound", force=True)
    assert answer == {"result": "ok"}
    assert calls == [("GET", SEARCH), ("POST", f"/api/core/service/{action}/unbound")]


@pytest.mark.parametrize("name", ["pf", "webgui", "configd", "login", "routing", "sysctl"])
async def test_a_locked_service_is_not_stopped(writable: None, name: str) -> None:
    calls: list[tuple[str, str]] = []
    with pytest.raises(ServiceLockedError) as caught:
        await _client(calls).stop_service(name, force=True)
    assert caught.value.status_code == 409
    assert f"({name})" in str(caught.value) and "Nothing was done" in str(caught.value)
    assert calls == [("GET", SEARCH)]


@pytest.mark.parametrize("action", ["start", "stop", "restart"])
async def test_a_service_named_like_a_read_is_acted_on_once(writable: None, action: str) -> None:
    """The name is the last part of the path, and "statsd" was taken for a read: when the
    box closed the connection it was sent again, and then counted as never sent."""
    calls: list[str] = []

    def respond(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"rows": [_row("statsd", 0, "StatsD")]})
        calls.append(request.url.path)
        raise httpx.RemoteProtocolError("Server disconnected", request=request)

    client = _client([])
    client._client = httpx.AsyncClient(
        base_url="https://192.0.2.1", transport=httpx.MockTransport(respond)
    )
    with pytest.raises(AdapterUnreadableWriteError):
        await getattr(client, f"{action}_service")("statsd", force=True)
    assert calls == [f"/api/core/service/{action}/statsd"]


async def test_a_locked_service_can_still_be_restarted(writable: None) -> None:
    # OPNsense's own GUI offers Restart for a locked service.
    calls: list[tuple[str, str]] = []
    await _client(calls).restart_service("webgui", force=True)
    assert calls[-1] == ("POST", "/api/core/service/restart/webgui")


async def test_a_service_with_instances_is_found_by_its_name(writable: None) -> None:
    calls: list[tuple[str, str]] = []
    await _client(calls).stop_service("openvpn", force=True)
    assert calls[-1] == ("POST", "/api/core/service/stop/openvpn")


@pytest.mark.parametrize("services", [{"rows": None}, ["pf"], {"total": 0}])
async def test_an_unreadable_service_list_acts_on_nothing(writable: None, services: Any) -> None:
    calls: list[tuple[str, str]] = []
    with pytest.raises(OPNsenseAPIError):
        await _client(calls, services).stop_service("unbound", force=True)
    assert all(method == "GET" for method, _ in calls)


async def test_read_only_mode_refuses_before_the_box_is_contacted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(client_module, "_is_adapter_read_only", lambda: True)
    calls: list[tuple[str, str]] = []
    with pytest.raises(AdapterReadOnlyError):
        await _client(calls).restart_service("unbound", force=True)
    assert calls == []


async def test_the_gateway_page_gets_a_409_or_a_404(writable: None) -> None:
    adapter = _adapter(_client([]))
    locked = await adapter.stop_service("pf")
    assert not locked.success and locked.error_code == "CONFLICT"
    assert "Packet Filter (pf)" in (locked.error or "")
    missing = await adapter.start_service("fsdnbogus")
    assert not missing.success and missing.error_code == "NOT_FOUND"
    done = await adapter.restart_service("pf")
    assert done.success, done.error
