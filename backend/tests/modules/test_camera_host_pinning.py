# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A stored camera or NVR host is contacted at the address that was checked.

``check_stored_camera_host`` resolved a stored hostname, checked the address
(private, not loopback, link-local or metadata), then returned the NAME, and
its callers built the adapter with the name. The transport resolved it again,
so a name that answered with a private address during the check could answer
with a forbidden one when the stored login was sent (DNS rebinding). The ONVIF
snapshot also retried a 401 with HTTP Basic, sending the stored login in clear
to whatever the name resolved to by then.

No device is contacted: DNS is a table, and HTTP is a recorder.
"""

from __future__ import annotations

import socket
import threading
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock
from uuid import uuid4

import httpx
import pytest

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.onvif.adapter import ONVIFAdapter
from app.core.crypto import encrypt_credential
from app.modules.cameras.host_guard import CameraHostRefused, check_stored_camera_host
from app.modules.cameras.service import (
    AudioService,
    CameraError,
    NVRDiscoveryService,
    StreamService,
    ThermalService,
)

_REAL_GETADDRINFO = socket.getaddrinfo


@pytest.fixture
def dns(monkeypatch):
    """Hostnames answer from ``table``; the answer can be changed mid-test."""
    table: dict[str, list[str]] = {}

    def fake(host, port, family=0, type=0, proto=0, flags=0):
        if host not in table:
            return _REAL_GETADDRINFO(host, port, family, type, proto, flags)
        return [
            (
                socket.AF_INET6 if ":" in ip else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (ip, 0),
            )
            for ip in table[host]
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return table


def test_a_hostname_comes_back_as_the_address_that_was_checked(dns) -> None:
    dns["cam.lan.test"] = ["10.1.2.3"]
    assert check_stored_camera_host("cam.lan.test") == "10.1.2.3"


def test_an_ip_literal_comes_back_unchanged() -> None:
    assert check_stored_camera_host(" 192.168.5.6 ") == "192.168.5.6"


def test_a_dual_stack_name_is_pinned_to_its_ipv4_address(dns) -> None:
    dns["cam.dual.test"] = ["fd00::5", "10.1.2.4"]
    assert check_stored_camera_host("cam.dual.test") == "10.1.2.4"


def test_a_name_with_only_ipv6_addresses_is_refused(dns) -> None:
    dns["cam.v6.test"] = ["fd00::6"]
    with pytest.raises(CameraHostRefused, match="IPv4"):
        check_stored_camera_host("cam.v6.test")


@pytest.mark.parametrize("vendor", ["onvif", "hikvision", "dahua"])
def test_the_adapter_connects_to_the_checked_address_not_the_name(dns, vendor) -> None:
    dns["cam.rebind.test"] = ["10.1.2.5"]
    adapter = StreamService._create_camera_adapter(
        host="cam.rebind.test", port=80, username="admin", password="pw", vendor=vendor
    )
    # The name now points at the metadata service; the adapter never asks again.
    dns["cam.rebind.test"] = ["169.254.169.254"]
    assert adapter.host == "10.1.2.5"
    if vendor != "hikvision":
        assert adapter._host_pinned is True


async def test_nvr_sync_discovers_at_the_checked_address(dns) -> None:
    dns["nvr.rebind.test"] = ["10.1.2.7"]
    nvr = SimpleNamespace(
        id="n1",
        ip_address="nvr.rebind.test",
        port=80,
        username="admin",
        password_encrypted=encrypt_credential("stored-secret"),
        vendor="Hikvision",
        device_type="hikvision",
    )

    class _Result:
        def scalar_one_or_none(self) -> Any:
            return nvr

    class _Db:
        async def execute(self, _q: Any) -> _Result:
            return _Result()

    seen: list[str] = []

    class _Stop(Exception):
        pass

    async def discover(host, *_a, **_k):
        seen.append(host)
        raise _Stop

    service = NVRDiscoveryService(_Db())  # type: ignore[arg-type]
    service.discover_channels = discover  # type: ignore[method-assign]
    with pytest.raises(_Stop):
        await service.sync_nvr("n1")  # type: ignore[arg-type]
    assert seen == ["10.1.2.7"]


class _Http:
    def __init__(self) -> None:
        self.auth: list[str] = []

    async def get(self, _url: str, *, auth: Any, timeout: float) -> httpx.Response:
        self.auth.append(type(auth).__name__)
        return httpx.Response(401, request=httpx.Request("GET", _url))


@pytest.mark.parametrize(
    ("pinned", "expected"),
    [(False, ["DigestAuth"]), (True, ["DigestAuth", "BasicAuth"])],
)
async def test_onvif_snapshot_offers_basic_auth_only_to_a_checked_address(
    pinned, expected
) -> None:
    adapter = ONVIFAdapter(
        host="10.1.2.8", username="admin", password="pw", port=80, host_pinned=pinned
    )
    adapter._connected = True
    http = _Http()
    adapter._http = http  # type: ignore[assignment]

    async def snapshot_uri(*_a: Any) -> str:
        return "http://10.1.2.8/onvif/snapshot.jpg"

    adapter._get_snapshot_uri = snapshot_uri  # type: ignore[method-assign]
    with pytest.raises(AdapterConnectionError):
        await adapter.get_snapshot(channel=1)
    assert http.auth == expected


@pytest.mark.parametrize(
    ("reported", "answers_on", "asked"),
    [
        ("http://10.0.0.5/snap.jpg", 80, ["http://10.1.2.8:80/snap.jpg"]),
        ("http://10.0.0.5:8899/snap.jpg", 8899, ["http://10.1.2.8:8899/snap.jpg"]),
        (
            "http://10.0.0.5/snap.jpg",
            8000,
            ["http://10.1.2.8:80/snap.jpg", "http://10.1.2.8:8000/snap.jpg"],
        ),
    ],
)
async def test_an_onvif_snapshot_is_fetched_on_the_port_the_camera_names(
    reported: str, answers_on: int, asked: list[str]
) -> None:
    """E1469: it was always asked for on the ONVIF port (8000 here), where many cameras
    have no pictures. The ONVIF port is still tried after it: a camera behind a forwarded
    port names a port that cannot be reached."""
    adapter = ONVIFAdapter(host="10.1.2.8", username="admin", password="pw", port=8000)
    adapter._connected = True
    urls: list[str] = []

    def answer(request: httpx.Request) -> httpx.Response:
        urls.append(f"http://{request.url.host}:{request.url.port or 80}{request.url.path}")
        if (request.url.port or 80) != answers_on:
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(200, headers={"content-type": "image/jpeg"}, content=b"picture")

    adapter._http = httpx.AsyncClient(transport=httpx.MockTransport(answer))

    async def snapshot_uri(*_a: Any) -> str:
        return reported

    adapter._get_snapshot_uri = snapshot_uri  # type: ignore[method-assign]
    try:
        assert await adapter.get_snapshot(channel=1) == b"picture"
    finally:
        await adapter._http.aclose()
    assert urls == asked


@pytest.mark.parametrize("ask", ["two-way audio", "thermal data", "thermal limits"])
async def test_a_stored_name_is_looked_up_outside_the_event_loop(monkeypatch, ask) -> None:
    """E883: these three looked the name up in the event loop: a name server that does not
    answer held up every other request."""
    threads: list[Any] = []
    hosts: list[str] = []

    def lookup(host, port, family=0, type=0, proto=0, flags=0):
        threads.append(threading.current_thread())
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 0))]

    def build(**kwargs):
        hosts.append(kwargs["host"])
        raise CameraError("no device here")

    camera = SimpleNamespace(
        id=uuid4(),
        nvr_id=None,
        ip_address="cam.lan.test",
        port=80,
        settings={"thermal_enabled": True},
        camera_type="thermal",
        username="viewer",
        password_encrypted=encrypt_credential("synthetic"),
        channel_id=1,
        vendor="hikvision",
    )
    db = SimpleNamespace(
        execute=AsyncMock(return_value=SimpleNamespace(scalar_one_or_none=lambda: camera))
    )
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.setattr(StreamService, "_create_camera_adapter", build)

    with pytest.raises(CameraError, match="no device here"):
        if ask == "two-way audio":
            await AudioService(db)._get_camera_and_adapter(camera.id, uuid4())
        elif ask == "thermal data":
            await ThermalService(db).get_thermal_data(camera.id, uuid4())
        else:
            await ThermalService(db).set_threshold_alert(camera.id, 0, 100, uuid4())

    assert hosts == ["10.1.2.3"]
    assert threads and threading.main_thread() not in threads
