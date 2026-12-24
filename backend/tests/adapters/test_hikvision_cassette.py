# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Hikvision adapter — replay against REAL recorded ISAPI payloads.

Record (lab): FREESDN_RECORD_FIXTURES=1 FREESDN_CASSETTE_DIR=<off-repo> plus
FREESDN_RECORD_HOST/USERNAME/PASSWORD pointed at a real NVR/camera. Reads only
(read-only-first on prod): every request these tests make is a GET. Absent → SKIP.
Structural assertions only.

The office NVR is recorded through an SSH forward to the build host's loopback
(FREESDN_RECORD_HOST=http://127.0.0.1:<port>; PLAN-27.01, office NVR item (d)).
FreeSDN refuses loopback device addresses, so while RECORDING to a loopback host,
and only then, the fixture below lets that one address through.
"""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlparse

import pytest

from app.adapters.base import AdapterResult, DiscoveredDevice
from tests.adapters._cassette_adapter import cassette_adapter
from tests.fixtures_harness import recording_enabled, use_cassette


def _loopback_record_host() -> str | None:
    """The recording host when it is a loopback address (an SSH forward), else None."""
    host = os.environ.get("FREESDN_RECORD_HOST", "").strip()
    name = urlparse(host).hostname if "://" in host else host
    try:
        return host if name and ipaddress.ip_address(name).is_loopback else None
    except ValueError:
        return None


@pytest.fixture(autouse=True)
def _tunnelled_recording_host(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = _loopback_record_host() if recording_enabled() else None
    if host is None:
        return
    request.getfixturevalue("loopback_devices_allowed")
    from app.adapters import base
    from app.adapters.hikvision import adapter as hikvision

    name = urlparse(host).hostname if "://" in host else host
    check_host, check_name = base.validate_host, hikvision._validate_host_not_ssrf
    monkeypatch.setattr(
        base,
        "validate_host",
        lambda h, **kw: h.strip().lower() if h == host else check_host(h, **kw),
    )
    monkeypatch.setattr(
        hikvision,
        "_validate_host_not_ssrf",
        lambda h, **kw: h if h == name else check_name(h, **kw),
    )


async def _adapter():
    # TEST-NET-1 host (RFC 5737) so construction passes the SSRF guard in replay.
    return await cassette_adapter(
        "hikvision",
        host="192.0.2.10",
        username="replay",
        password="replay",
        port=80,
    )


@pytest.mark.asyncio
async def test_discover_devices_parses_real_payload() -> None:
    with use_cassette("hikvision/discover_devices"):
        async with await _adapter() as adapter:
            devices = await adapter.discover_devices()
    assert isinstance(devices, list)
    for d in devices:
        assert isinstance(d, DiscoveredDevice)


@pytest.mark.asyncio
async def test_the_recorded_nvr_reports_its_memory_and_channel_states() -> None:
    """The office NVR (27.01): memory from the nested list, real online states."""
    with use_cassette("hikvision/get_full_system_info"):
        async with await _adapter() as adapter:
            info = await adapter.get_full_system_info()
    status = info["system_status"]
    assert 0 < status["memory_usage"] <= 100
    assert status["memory_used_mb"] > 0
    # it records on a schedule (Enable=false on every track), codec from the description
    tracks = info["recording_tracks"]
    assert any(t["enabled"] is True and t["stream"] == "main" for t in tracks)
    assert all(
        t["loop_enable"] is None and "hikvision.com" not in (t["codec"] or "") for t in tracks
    )
    with use_cassette("hikvision/discover_devices"):
        async with await _adapter() as adapter:
            devices = await adapter.discover_devices()
    assert any(d.status == "online" for d in devices)


@pytest.mark.parametrize(
    "cassette,method",
    [
        ("hikvision/get_full_system_info", "get_full_system_info"),
        ("hikvision/get_channels", "get_channels"),
        ("hikvision/get_event_state", "get_event_state"),
    ],
)
@pytest.mark.asyncio
async def test_reads_return_normalized(cassette: str, method: str) -> None:
    with use_cassette(cassette):
        async with await _adapter() as adapter:
            result = await getattr(adapter, method)()
    assert result is not None
    assert isinstance(result, (AdapterResult, dict, list))
