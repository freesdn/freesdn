# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
from __future__ import annotations

import time

import httpx
import pytest

from app.adapters.capabilities import Capability
from app.adapters.exceptions import AdapterConnectionError
from app.adapters.unifi_protect.adapter import UniFiProtectAdapter


@pytest.mark.asyncio
async def test_nvr_and_camera_inventory_uses_real_capabilities():
    adapter = UniFiProtectAdapter("protect.example.invalid", "synthetic-user", "synthetic-password")
    adapter._bootstrap = {
        "nvr": {"mac": "02:00:00:00:00:01", "name": "Test NVR", "host": "192.0.2.1"},
        "cameras": [
            {
                "mac": "02:00:00:00:00:02",
                "name": "PTZ",
                "host": "192.0.2.2",
                "isConnected": True,
                "featureFlags": {"hasMotionZones": True, "hasPanTilt": True},
            },
            {
                "mac": "02:00:00:00:00:03",
                "name": "Fixed",
                "host": "192.0.2.3",
                "isConnected": False,
            },
        ],
    }
    try:
        devices = await adapter.discover_devices()
    finally:
        await adapter.disconnect()
    assert len(devices) == 3
    assert devices[0].capabilities == [Capability.CAMERA_STREAM_RTSP]
    assert set(devices[1].capabilities) == {
        Capability.CAMERA_STREAM_RTSP,
        Capability.CAMERA_MOTION_DETECTION,
        Capability.CAMERA_PTZ,
    }
    assert devices[1].device_type == "camera_ptz" and devices[1].status == "online"
    assert devices[2].capabilities == [Capability.CAMERA_STREAM_RTSP]
    assert devices[2].status == "offline"


async def test_a_cameras_uptime_is_in_seconds_and_a_lost_camera_is_offline():
    """E892: the start time in milliseconds was stored as the uptime, which failed the save,
    and a camera that was not connected kept reading "online"."""
    adapter = UniFiProtectAdapter("protect.example.invalid", "synthetic-user", "synthetic-password")
    started = int((time.time() - 3600) * 1000)
    adapter._bootstrap = {
        "cameras": [
            {"id": "up", "isConnected": True, "upSince": started},
            {"id": "lost", "isConnected": False, "upSince": started},
            {"id": "new", "isConnected": True, "upSince": None},
        ]
    }
    try:
        read = {name: await adapter.get_device_status(name) for name in ("up", "lost", "new")}
    finally:
        await adapter.disconnect()

    assert 3600 <= read["up"]["uptime"] < 3660
    assert (read["lost"]["uptime"], read["new"]["uptime"]) == (None, None)
    assert [read[name]["status"] for name in read] == ["online", "offline", "online"]


@pytest.mark.parametrize(
    "error", [httpx.ReadTimeout, httpx.ConnectError, httpx.RemoteProtocolError]
)
@pytest.mark.parametrize("fails_at", ["/api/auth/login", "/proxy/protect/api/bootstrap"])
async def test_a_host_lost_while_connecting_is_a_connection_error(error, fails_at):
    """E435: lost after the login, the library's own error came out, which no caller takes
    for an unreachable host."""

    def answer(request):
        if request.url.path == fails_at:
            raise error("gone", request=request)
        return httpx.Response(200, json={})

    adapter = UniFiProtectAdapter("protect.example.invalid", "synthetic-user", "synthetic-password")
    await adapter._client.aclose()
    adapter._client = httpx.AsyncClient(
        transport=httpx.MockTransport(answer), base_url=adapter.base_url
    )
    try:
        with pytest.raises(AdapterConnectionError, match="host unreachable: gone"):
            await adapter.connect()
    finally:
        await adapter.disconnect()


async def test_a_console_without_protect_is_logged_out_again():
    """E717: the login was taken and the bootstrap read then failed, so the adapter never
    counted as connected and its logout was skipped: every connection test of a console
    without Protect left a session behind."""
    calls = []

    def answer(request):
        calls.append((request.url.path, request.headers.get("X-CSRF-Token")))
        if request.url.path == "/api/auth/login":
            return httpx.Response(200, json={}, headers={"x-csrf-token": "synthetic-token"})
        return httpx.Response(200, text="<html></html>", headers={"content-type": "text/html"})

    adapter = UniFiProtectAdapter("protect.example.invalid", "synthetic-user", "synthetic-password")
    await adapter._client.aclose()
    adapter._client = httpx.AsyncClient(
        transport=httpx.MockTransport(answer), base_url=adapter.base_url
    )
    result = await adapter.test_connection()
    assert not result.success and result.error_code == "PROTECT_NOT_INSTALLED"
    assert calls[-1] == ("/api/auth/logout", "synthetic-token")
    assert adapter._client.is_closed
