# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Discovery on the lab VLANs (device-free; the answers are the lab boxes' own, no login).

A FreeSDN scan of the three lab segments (761 addresses, 2026-12-10) found 16 hosts:
- FreeSDN's own page was called a UniFi controller: its description says "unified";
- OpenWrt was not named (its page only sends the browser to LuCI), nor the Proxmox nodes
  (they answer on 8006, which a scan from the Discovery page never tried);
- no host carried the driver that adopting it would pick, so the page showed every host
  as new, and a host was "manageable" whenever it had any likely type;
- OPNsense scored 0.4, under the adopt threshold: discovery calls it "opnsense", the
  driver registry names its maker "deciso" (pfSense, UniFi and Omada the same), so
  adopting it from a scan made a generic device.
"""

from __future__ import annotations

import httpx
import pytest

from app.api.v1.endpoints import discovery as disc
from app.core import discovery_http as probes
from app.services.scanner import DiscoveredHost, NetworkScanner, ScanConfig, ServiceProber

FREESDN_PAGE = (
    '<!doctype html><html lang="en"><head><meta charset="UTF-8" />'
    '<meta property="og:description" content="Explore the unified FreeSDN dashboard with '
    'real data" /><title>FreeSDN</title></head><body><div id="root"></div></body></html>'
)
UNIFI_PAGE = "<!doctype html><html><head><title>UniFi Network</title></head><body></body></html>"
OPENWRT_PAGE = (
    '<!DOCTYPE html><html><head><meta http-equiv="Cache-Control" content="no-cache" />'
    '<meta http-equiv="refresh" content="0; URL=cgi-bin/luci/" /></head><body>'
    '<a href="cgi-bin/luci/">LuCI - Lua Configuration Interface</a></body></html>'
)
PROXMOX_PAGE = (
    "<!DOCTYPE html><html><head><title>pve1 - Proxmox Virtual Environment</title>"
    '<link rel="icon" href="/pve2/images/logo-128.png" /></head><body></body></html>'
)


@pytest.fixture
def lab_hosts(monkeypatch):
    """The lab hosts as the scanner's probe client sees them."""
    monkeypatch.setattr(probes, "resolve_and_pin_host", lambda host: host)
    html = {"content-type": "text/html"}
    routes = {
        ("10.0.0.10", 443, "/"): (200, html, FREESDN_PAGE),
        ("10.0.0.10", 80, "/"): (308, {"location": "https://10.0.0.10/"}, ""),
        ("10.0.0.12", 8443, "/"): (200, html, UNIFI_PAGE),
        ("10.0.0.13", 80, "/"): (200, html, OPENWRT_PAGE),
        ("10.0.0.13", 443, "/"): (200, html, OPENWRT_PAGE),
        ("10.0.0.21", 8006, "/"): (
            200,
            html | {"server": "pve-api-daemon/3.0"},
            PROXMOX_PAGE,
        ),
    }
    schemes: dict[int, str] = {}

    class Body(httpx.AsyncByteStream):
        def __init__(self, data: bytes) -> None:
            self.data = data

        async def __aiter__(self):
            yield self.data

    def handler(request: httpx.Request) -> httpx.Response:
        assert "authorization" not in request.headers, "no login is sent"
        default = 443 if request.url.scheme == "https" else 80
        port = request.url.port or default
        schemes[port] = request.url.scheme
        status, headers, text = routes.get(
            (request.url.host, port, request.url.path), (404, {}, "not found")
        )
        return httpx.Response(status, headers=headers, stream=Body(text.encode()))

    factory = probes.build_async_client
    monkeypatch.setattr(
        probes,
        "build_async_client",
        lambda **kw: factory(**kw, transport=httpx.MockTransport(handler)),
    )
    return schemes


async def _scan(ip: str, ports: list[int]) -> DiscoveredHost:
    config = ScanConfig(targets=[ip])
    prober = ServiceProber(config)
    host = DiscoveredHost(ip_address=ip, open_tcp_ports=ports, services={})
    host.services.update(await prober.probe_host(ip, ports))
    scanner = NetworkScanner(config)
    host.likely_device_types = scanner._classify_device(host)
    host.vendor = host.vendor or scanner._detect_vendor(host)
    return host


async def test_freesdn_itself_is_not_a_unifi_controller(lab_hosts) -> None:
    host = await _scan("10.0.0.10", [22, 80, 443])
    assert host.vendor is None
    assert "unifi_controller" not in host.likely_device_types


async def test_a_unifi_page_still_names_unifi(lab_hosts) -> None:
    host = await _scan("10.0.0.12", [22, 8443])
    assert host.vendor == "unifi_controller"
    assert host.likely_device_types[0] == "unifi_controller"


async def test_openwrt_is_found_as_a_router(lab_hosts) -> None:
    host = await _scan("10.0.0.13", [22, 80, 443])
    assert host.vendor == "openwrt"
    assert host.likely_device_types[0] == "router"


async def test_a_proxmox_node_is_found_on_its_own_port(lab_hosts) -> None:
    # The Discovery page always sends this list; the scanner adds its own ports to it.
    config = ScanConfig(targets=["10.0.0.21"], tcp_ports=[22, 23, 80, 443, 554, 8080, 8443])
    assert 8006 in set(config.tcp_ports) | set(config.network_device_ports)

    host = await _scan("10.0.0.21", [22, 8006])
    assert lab_hosts[8006] == "https"
    assert host.vendor == "proxmox"
    assert host.likely_device_types == ["hypervisor"]


def _host(ip: str, vendor: str | None, kind: str | None, ports: list[int]) -> dict:
    return {
        "ip_address": ip,
        "vendor": vendor,
        "device_type": kind,
        "likely_device_types": [kind] if kind else [],
        "open_ports": ports,
    }


def test_a_scan_result_carries_the_driver_adoption_would_pick() -> None:
    res = disc._results_response(
        {
            "scan_id": "lab",
            "results": [
                _host("10.250.0.10", None, "managed_network_device", [22, 80, 443]),
                _host("10.250.0.11", "opnsense", "firewall", [22, 443]),
                _host("10.250.0.12", "pfsense", "firewall", [22, 80, 443]),
                _host("10.250.0.13", "openwrt", "router", [22, 80, 443]),
                _host("10.250.0.14", "mikrotik", "router", [22, 23, 80, 443]),
                _host("10.250.0.21", "proxmox", "hypervisor", [22, 8006]),
                _host("10.250.9.11", "unifi_controller", "unifi_controller", [22, 8443]),
                _host("10.250.20.21", "hikvision", "camera", [80, 443, 554, 8000, 8443]),
                _host("10.250.20.31", "grandstream", "voip_phone", [22, 80, 443]),
            ],
        }
    )
    picked = {
        d.ip_address: d.driver_match.driver_id if d.driver_match else None for d in res.devices
    }
    assert picked == {
        "10.250.0.10": None,
        "10.250.0.11": "opnsense_api",
        "10.250.0.12": "pfsense_api",
        "10.250.0.13": "openwrt_ubus",
        "10.250.0.14": "mikrotik_routeros",
        "10.250.0.21": "proxmox_ve",
        "10.250.9.11": "unifi_network",
        "10.250.20.21": "hikvision_isapi",
        "10.250.20.31": "grandstream_gxp",
    }
    assert [d.is_manageable for d in res.devices] == [False] + [True] * 8
    assert res.total_manageable == 8
    opnsense = res.devices[1].driver_match
    assert opnsense.adapter_type == "opnsense"
    assert opnsense.confidence >= 0.5
    assert any("opnsense" in r for r in opnsense.match_reasons)


@pytest.mark.parametrize(
    ("vendor", "kind", "ports", "driver"),
    [
        ("opnsense", "firewall", [22, 443], "opnsense_api"),
        ("pfsense", "firewall", [80, 443], "pfsense_api"),
        ("unifi_controller", "unifi_controller", [8443], "unifi_network"),
        ("omada_controller", "omada_controller", [8043], "omada_controller"),
    ],
)
def test_adopting_a_product_picks_its_driver(vendor, kind, ports, driver) -> None:
    picked = disc._auto_pick_driver(
        vendor=vendor, device_type=kind, open_ports=ports, fingerprint_data={}
    )
    assert picked == driver
