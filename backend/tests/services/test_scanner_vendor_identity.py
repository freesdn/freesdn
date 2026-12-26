# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Discovery names a vendor whose page does not (device-free).

The answers below are the lab devices' own (2026-12-09, no login sent): two Hikvision
cameras whose web page names nobody (Server "webserver" or none, an empty title) and a
Grandstream GXP2170 whose page is a generic web app. A scan of the three found every
host and port but no vendor, typed the phone a managed network device, and so matched
no driver for any of them.
"""

from __future__ import annotations

import httpx
import pytest

from app.core import discovery_http as probes
from app.services.scanner import (
    DiscoveredHost,
    NetworkScanner,
    ScanConfig,
    ServiceProber,
    identify_by_api,
)

CAMERA_PAGE = "<!doctype html><html><head><title></title></head><body></body></html>"
ACTIVATE = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<ActivateStatus version="1.0" '
    'xmlns="http://www.hikvision.com/ver10/XMLSchema">\n<Activated>true</Activated>\n'
    "</ActivateStatus>\n"
)
PHONE_PAGE = (
    "<!doctype html><html><head><title>Loading Web Application</title>"
    '<script src="webapp/webapp.nocache.js"></script></head><body></body></html>'
)
LOCKOUT = '{ "response": "success", "body": "ok" }'


def _device(routes: dict[str, httpx.Response]):
    asked: list[str] = []

    async def get(url: str) -> httpx.Response:
        path = httpx.URL(url).path
        asked.append(path)
        return routes.get(path, httpx.Response(404, text="not found"))

    return get, asked


@pytest.mark.parametrize(("ports", "kind"), [({80, 554, 8000}, "camera"), ({80, 8000}, "nvr")])
async def test_a_hikvision_device_is_named_by_its_activation_state(ports, kind) -> None:
    get, asked = _device({"/SDK/activateStatus": httpx.Response(200, text=ACTIVATE)})
    assert await identify_by_api(get, "http://10.0.0.21:80", ports=ports, title="") == (
        "hikvision",
        kind,
    )
    assert asked == ["/SDK/activateStatus"]


async def test_a_grandstream_phone_is_named_by_its_lockout_state() -> None:
    get, asked = _device({"/cgi-bin/api-get_lockout": httpx.Response(200, text=LOCKOUT)})
    found = await identify_by_api(
        get, "https://10.0.0.31:443", ports={22, 80, 443}, title="Loading Web Application"
    )
    assert found == ("grandstream", "voip_phone")
    assert asked == ["/cgi-bin/api-get_lockout"]


async def test_nothing_is_asked_without_a_hint() -> None:
    get, asked = _device({})
    assert await identify_by_api(get, "http://10.0.0.5:80", ports={22, 80}, title="") is None
    assert asked == []


@pytest.mark.parametrize(
    "answer",
    [
        httpx.Response(200, text="<html>activateStatus</html>"),  # another vendor's page
        httpx.Response(401, text=ACTIVATE),
        httpx.Response(200, text='{"response": "success"}'),  # no body: not the phone API
        httpx.Response(200, text="not json"),
    ],
)
async def test_a_look_alike_answer_names_nobody(answer) -> None:
    get, _ = _device({"/SDK/activateStatus": answer, "/cgi-bin/api-get_lockout": answer})
    assert (
        await identify_by_api(
            get, "http://10.0.0.9:80", ports={80, 554}, title="Loading Web Application"
        )
        is None
    )


@pytest.fixture
def lab_devices(monkeypatch):
    """The three lab devices as the scanner's probe client sees them."""
    monkeypatch.setattr(probes, "resolve_and_pin_host", lambda host: host)

    async def rtsp(self, host, port=554):
        return {"service": "rtsp", "port": port, "available": True}

    monkeypatch.setattr(ServiceProber, "probe_rtsp", rtsp)
    html = {"content-type": "text/html"}
    routes = {
        ("10.0.0.21", 80, "/"): (200, html | {"server": "webserver"}, CAMERA_PAGE),
        ("10.0.0.21", 80, "/SDK/activateStatus"): (
            200,
            {"content-type": "application/xml"},
            ACTIVATE,
        ),
        ("10.0.0.31", 80, "/"): (301, {"location": "https://10.0.0.31/"}, ""),
        ("10.0.0.31", 443, "/"): (200, html | {"server": "lighttpd/1.4.55"}, PHONE_PAGE),
        ("10.0.0.31", 443, "/cgi-bin/api-get_lockout"): (
            200,
            {"content-type": "application/json"},
            LOCKOUT,
        ),
    }

    class Body(httpx.AsyncByteStream):
        """A device answer as a stream, the way the probe client reads it."""

        def __init__(self, data: bytes) -> None:
            self.data = data

        async def __aiter__(self):
            yield self.data

    def handler(request: httpx.Request) -> httpx.Response:
        assert "authorization" not in request.headers, "no login is sent"
        default = 443 if request.url.scheme == "https" else 80
        key = (request.url.host, request.url.port or default, request.url.path)
        status, headers, text = routes.get(key, (404, {}, "not found"))
        return httpx.Response(status, headers=headers, stream=Body(text.encode()))

    factory = probes.build_async_client
    monkeypatch.setattr(
        probes,
        "build_async_client",
        lambda **kw: factory(**kw, transport=httpx.MockTransport(handler)),
    )


async def _scan(ip: str, ports: list[int]) -> DiscoveredHost:
    config = ScanConfig(targets=[ip])
    prober = ServiceProber(config)
    host = DiscoveredHost(ip_address=ip, open_tcp_ports=ports, services={})
    host.services.update(await prober.probe_host(ip, ports))
    scanner = NetworkScanner(config)
    host.likely_device_types = scanner._classify_device(host)
    host.vendor = host.vendor or scanner._detect_vendor(host)
    return host


async def test_the_lab_camera_is_found_as_a_hikvision_camera(lab_devices) -> None:
    host = await _scan("10.0.0.21", [80, 554, 8000])
    assert host.vendor == "hikvision"
    assert host.likely_device_types[:2] == ["camera", "hikvision_camera"]


async def test_the_lab_phone_is_found_as_a_grandstream_phone(lab_devices) -> None:
    host = await _scan("10.0.0.31", [22, 80, 443])
    assert host.vendor == "grandstream"
    assert host.likely_device_types == ["voip_phone"]


def test_the_types_found_match_the_drivers() -> None:
    from app.api.v1.endpoints.discovery import _score_drivers

    for vendor, kind, ports, driver in (
        ("hikvision", "camera", [80, 554, 8000], "hikvision_isapi"),
        ("grandstream", "voip_phone", [22, 80, 443], "grandstream_gxp"),
    ):
        best = _score_drivers(
            vendor=vendor, device_type=kind, open_ports=ports, fingerprint_data={}
        )
        assert best and best[0]["driver_id"] == driver, (vendor, best[:2])


@pytest.mark.parametrize(
    ("title", "found"),
    [
        ("Unified Network Management Platform", False),
        ("Red unificada", False),
        ("Ubiquiti airOS", False),
        ("UniFi Network", True),
    ],
)
def test_a_title_with_the_word_unified_is_no_unifi_controller(title, found) -> None:
    """E1304."""
    host = DiscoveredHost(
        ip_address="192.0.2.8", open_tcp_ports=[443], services={443: {"title": title}}
    )
    assert ("unifi_controller" in NetworkScanner(
        ScanConfig(targets=[host.ip_address])
    )._classify_device(host)) is found
