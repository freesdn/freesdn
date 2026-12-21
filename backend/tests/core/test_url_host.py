# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""Device clients reach an IPv6 management address: the host goes into URLs in brackets.

Before 27.01 every client built ``f"{scheme}://{host}:{port}"`` from the bare host, so
``fd00::10`` made a URL whose colons read as a port and no request could be sent.
"""

import re
from pathlib import Path

import httpx
import pytest

from app.adapters.grandstream.client import GrandstreamPhoneClient
from app.adapters.hikvision.adapter import HikvisionAdapter, _isapi_base_url
from app.adapters.mikrotik.client import MikroTikClient
from app.adapters.openwrt.client import OpenWRTClient
from app.adapters.opnsense.client import OPNsenseClient
from app.adapters.pfsense.client import PfSenseClient
from app.adapters.truenas.client import TrueNASClient
from app.adapters.truenas.ws_client import TrueNASWSClient
from app.core.url_host import url_host
from app.modules.cameras import restream

V6 = "fd00::10"


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        (V6, "[fd00::10]"),
        ("[fd00::10]", "[fd00::10]"),  # already bracketed: unchanged, safe twice
        ("::1", "[::1]"),
        ("10.250.0.11", "10.250.0.11"),
        ("opnsense.lab", "opnsense.lab"),
        ("", ""),
    ],
)
def test_url_host_brackets_only_an_ipv6_literal(host: str, expected: str) -> None:
    assert url_host(host) == expected
    assert url_host(url_host(host)) == expected


@pytest.mark.parametrize(
    "url",
    [
        OPNsenseClient(V6, "key", "secret").base_url,
        PfSenseClient(V6, "key", "secret").base_url,
        MikroTikClient(V6, "user", "pass", port=443).base_url,
        OpenWRTClient(V6, "user", "pass").base_url,
        GrandstreamPhoneClient(V6, "pass")._base_url,
        TrueNASClient(V6, api_key="key").base_url,
        TrueNASWSClient(host=V6, api_key="key")._uri,
        _isapi_base_url(V6, 8080),
        HikvisionAdapter(V6, "user", "pass").get_rtsp_url_internal(channel=1),
        HikvisionAdapter(V6, "user", "pass").get_rtsp_url_safe(channel=1),
    ],
    ids=[
        "opnsense",
        "pfsense",
        "mikrotik",
        "openwrt",
        "grandstream",
        "truenas",
        "truenas-ws",
        "hikvision-isapi",
        "hikvision-rtsp",
        "hikvision-rtsp-masked",
    ],
)
def test_clients_build_a_usable_url_for_an_ipv6_host(url: str) -> None:
    parsed = httpx.URL(url)
    assert parsed.host == V6
    assert parsed.port in (None, 443, 80, 554, 8080)


async def test_phone_discovery_probes_an_ipv6_phone_in_brackets() -> None:
    # A discovery scan accepts an IPv6 subnet and the single-phone test an IPv6 address.
    from app.modules.voip import discovery

    seen: list[str] = []

    class _Answer:
        status = 404

        async def __aenter__(self) -> "_Answer":
            return self

        async def __aexit__(self, *_: object) -> bool:
            return False

    class _Session:
        def get(self, url: str, **_: object) -> _Answer:
            seen.append(url)
            return _Answer()

    assert await discovery._probe_generic_http(_Session(), V6) is None  # type: ignore[arg-type]
    assert [httpx.URL(url).host for url in seen] == [V6]


def test_go2rtc_rtsp_address_brackets_an_ipv6_service_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(restream.settings, "GO2RTC_URL", "http://[fd00::20]:1984")
    assert httpx.URL(restream.address("cam1")).host == "fd00::20"


# A client that formats a bare host into a URL again would break IPv6 again.
_BARE_HOST_URL = re.compile(
    r"(?:://|@)\{(?:[\w.]*\.)?(?:host|pinned|target|address|ip|ip_address)\}"
)


def test_no_device_client_formats_a_bare_host_into_a_url() -> None:
    app = Path(__file__).resolve().parents[2] / "app"
    roots = [app / "adapters", app / "modules" / "cameras", app / "modules" / "voip"]
    offenders = [
        f"{path.relative_to(app)}:{number}"
        for root in roots
        for path in sorted(root.rglob("*.py"))
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
        if _BARE_HOST_URL.search(line) and not line.lstrip().startswith("#")
    ]
    assert offenders == [], "use app.core.url_host.url_host for the URL host: " + ", ".join(
        offenders
    )
