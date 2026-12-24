# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The ONVIF SOAP session follows a redirect only on its own origin (S13-1).

zeep's own requests session follows a camera's redirect anywhere: a camera, or whatever
answers at its address, could send the next SOAP call, its WS-Security login included,
to another host on FreeSDN's network and have that host's answer read as the camera's.
The rule is S13's for the httpx and aiohttp clients: the same scheme, host and port, or
HTTP to HTTPS on the same host. Each test sends through the real session with canned
answers, so requests' own follow logic runs.
"""

from __future__ import annotations

import contextlib
import socket
import threading
from typing import Any
from urllib.parse import urlsplit

import pytest
import requests

from app.adapters.onvif.adapter import (
    ONVIFAdapter,
    OnvifRedirectRefused,
    _name_refusal,
    same_origin_soap_session,
)

SERVICE = "http://192.0.2.30/onvif/device_service"


class _Canned(requests.adapters.BaseAdapter):
    """Answers each request with the next canned (status, location) and keeps the URLs
    it was sent to."""

    def __init__(self, answers: list[tuple[int, str | None]]) -> None:
        super().__init__()
        self.answers = answers
        self.sent: list[str] = []

    def send(self, request: Any, **_: Any) -> requests.Response:
        self.sent.append(request.url)
        status, location = self.answers.pop(0)
        response = requests.Response()
        response.status_code = status
        if location is not None:
            response.headers["Location"] = location
        response.url = request.url
        response.request = request
        response._content = b"<ok/>"
        return response

    def close(self) -> None:
        return None


def _session(answers: list[tuple[int, str | None]]) -> tuple[Any, _Canned]:
    session = same_origin_soap_session()
    canned = _Canned(answers)
    session.mount("http://", canned)
    session.mount("https://", canned)
    return session, canned


@pytest.mark.parametrize(
    "location",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://192.0.2.31/onvif/device_service",
        "http://192.0.2.30:8080/onvif/device_service",
        "https://192.0.2.30.example.net/onvif/device_service",
        "ftp://192.0.2.30/onvif/device_service",
    ],
)
def test_a_redirect_off_the_cameras_origin_is_not_followed(location: str) -> None:
    session, canned = _session([(302, location), (200, None)])

    with pytest.raises(OnvifRedirectRefused, match="192.0.2.30 answered with a redirect"):
        session.post(SERVICE, data=b"<soap/>")
    assert canned.sent == [SERVICE]


@pytest.mark.parametrize(
    ("location", "followed"),
    [
        ("/onvif/media_service", "http://192.0.2.30/onvif/media_service"),
        ("http://192.0.2.30:80/onvif/media", "http://192.0.2.30:80/onvif/media"),
        ("https://192.0.2.30/onvif/device_service", "https://192.0.2.30/onvif/device_service"),
    ],
)
def test_a_redirect_on_its_origin_or_to_https_is_followed(location: str, followed: str) -> None:
    session, canned = _session([(307, location), (200, None)])

    answer = session.post(SERVICE, data=b"<soap/>")

    assert answer.status_code == 200
    assert canned.sent == [SERVICE, followed]


async def test_the_cameras_transport_uses_that_session(monkeypatch: pytest.MonkeyPatch) -> None:
    import onvif

    built: dict[str, Any] = {}

    class _Camera:
        def __init__(self, **kwargs: Any) -> None:
            built.update(kwargs)

        def update_xaddrs(self) -> None:
            return None

    monkeypatch.setattr(onvif, "ONVIFCamera", _Camera)
    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    await adapter._create_onvif_camera()
    session = built["transport"].session
    canned = _Canned([(302, "http://169.254.169.254/"), (200, None)])
    session.mount("http://", canned)

    with pytest.raises(OnvifRedirectRefused):
        session.post(SERVICE, data=b"<soap/>")
    assert canned.sent == [SERVICE]
    assert session.headers["Connection"] == "close"


@pytest.mark.parametrize(
    ("named", "sent"),
    [
        ("http://169.254.169.254/onvif/Events", "http://192.0.2.30/onvif/Events"),
        ("http://192.0.2.31:8080/onvif/Events", "http://192.0.2.30:8080/onvif/Events"),
        ("http://login:x@192.0.2.30/onvif/Events", "http://192.0.2.30/onvif/Events"),
        ("http://192.0.2.30/onvif/Events", "http://192.0.2.30/onvif/Events"),
    ],
)
def test_a_service_address_the_camera_reports_is_called_on_the_camera(
    named: str, sent: str
) -> None:
    """GetCapabilities' XAddrs and a pull point's address are the camera's word, and
    onvif-zeep calls them as given (the events service even inside update_xaddrs): a
    camera that named another host had FreeSDN's SOAP calls, its login with them, sent
    there. Every call now goes to the camera's own host."""
    session = same_origin_soap_session("192.0.2.30")
    canned = _Canned([(200, None)])
    session.mount("http://", canned)

    session.post(named, data=b"<soap/>")

    assert canned.sent == [sent]


def test_an_ipv6_camera_keeps_its_brackets() -> None:
    session = same_origin_soap_session("fd00::30")
    canned = _Canned([(200, None)])
    session.mount("http://", canned)

    session.post("http://[fd00::31]:8000/onvif/Media", data=b"<soap/>")

    assert urlsplit(canned.sent[0]).netloc == "[fd00::30]:8000"


async def test_the_cameras_transport_sends_to_the_camera(monkeypatch: pytest.MonkeyPatch) -> None:
    import onvif

    built: dict[str, Any] = {}

    class _Camera:
        def __init__(self, **kwargs: Any) -> None:
            built.update(kwargs)

        def update_xaddrs(self) -> None:
            return None

    monkeypatch.setattr(onvif, "ONVIFCamera", _Camera)
    adapter = ONVIFAdapter(host="192.0.2.30", username="replay", password="replay", port=80)
    await adapter._create_onvif_camera()
    session = built["transport"].session
    canned = _Canned([(200, None)])
    session.mount("http://", canned)

    session.post("http://169.254.169.254/onvif/Events", data=b"<soap/>")

    assert canned.sent == ["http://192.0.2.30/onvif/Events"]


class _Headers(_Canned):
    """Keeps the Authorization header of each request it is sent."""

    def __init__(self) -> None:
        super().__init__([(200, None)])
        self.logins: list[str | None] = []

    def send(self, request: Any, **kw: Any) -> requests.Response:
        self.logins.append(request.headers.get("Authorization"))
        return super().send(request, **kw)


@pytest.mark.parametrize(
    "named", ["http://login:x@192.0.2.31/onvif/Events", "http://login:x@192.0.2.30/onvif/Events"]
)
def test_a_login_in_a_reported_address_is_not_sent(named: str) -> None:
    """12-17 evening logic review (Medium): requests made a Basic login of the userinfo
    in a service address the camera reported, and it stayed on the call moved to the
    camera's host."""
    session = same_origin_soap_session("192.0.2.30")
    canned = _Headers()
    session.mount("http://", canned)

    session.post(named, data=b"<soap/>")

    assert canned.sent == ["http://192.0.2.30/onvif/Events"]
    assert canned.logins == [None]


@pytest.mark.parametrize("own", [("freesdn", "own"), ("login", "x")])
def test_the_sessions_own_login_is_kept(own: tuple[str, str]) -> None:
    """12-18 review (Medium): a session login equal to the reported address's login
    was taken for the URL's and removed; a camera that needs it answered 401."""
    session = same_origin_soap_session("192.0.2.30")
    session.auth = own
    canned = _Headers()
    session.mount("http://", canned)

    session.post("http://login:x@192.0.2.31/onvif/Events", data=b"<soap/>")

    assert canned.logins == [requests.auth._basic_auth_str(*own)]


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_a_second_answer_of_the_name_server_is_checked_as_well(
    scheme: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The name is looked up for the check and once more by requests. A name server that
    alternates its answers got the call, login included, to FreeSDN's own host (E909)."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(5)
    port = listener.getsockname()[1]
    received: list[bytes] = []

    def answer() -> None:
        with contextlib.suppress(OSError):
            peer, _ = listener.accept()
            peer.settimeout(5)
            received.append(peer.recv(4096))
            peer.close()

    listening = threading.Thread(target=answer, daemon=True)
    listening.start()
    answers = iter(["192.0.2.30"])
    looked_up: list[str] = []

    def lookup(host: Any, asked_port: Any, *_a: Any, **_k: Any) -> list[Any]:
        looked_up.append(next(answers, "127.0.0.1"))
        address = (looked_up[-1], int(asked_port or 0))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", address)]

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    session = same_origin_soap_session("camera.example")
    try:
        with pytest.raises(requests.ConnectionError) as refused:
            session.post(f"{scheme}://camera.example:{port}/onvif", data="login", timeout=5)
    finally:
        listening.join(5)
        listener.close()
        session.close()
    assert looked_up == ["192.0.2.30", "127.0.0.1"]
    assert received == [b""]
    assert _name_refusal(refused.value) == (
        "The camera's name leads to an address FreeSDN does not connect to."
    )


def test_a_proxy_on_this_host_is_still_used() -> None:
    session = same_origin_soap_session("192.0.2.30")
    direct = session.get_adapter("http://192.0.2.30/")
    proxied = direct.proxy_manager_for("http://127.0.0.1:3128")
    own = direct.poolmanager.connection_from_url("http://192.0.2.30/").ConnectionCls
    assert proxied.connection_from_url("http://192.0.2.30/").ConnectionCls is not own
    session.close()
