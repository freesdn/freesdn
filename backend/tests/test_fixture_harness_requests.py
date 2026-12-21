# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""The cassette harness records and replays ``requests`` traffic too: the ONVIF adapter's
SOAP goes through onvif-zeep's requests session. Recording runs against a real aiohttp
server on loopback (standing in for the camera); replay runs with it gone. Each request
carries a WS-Security header with a fresh nonce, timestamp and password digest, as
onvif-zeep sends it: the harness must neither store it nor compare it.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
from datetime import UTC, datetime

import pytest
import requests
from aiohttp import web
from aiohttp.test_utils import TestServer

import tests.fixtures_harness as harness

SOAP = "application/soap+xml; charset=utf-8"
PASSWORD = "lab-onvif-pass"


def _security() -> str:
    nonce = os.urandom(16)
    created = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    digest = base64.b64encode(
        hashlib.sha1(nonce + created.encode() + PASSWORD.encode()).digest()
    ).decode()
    return (
        '<wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/'
        'oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsse:UsernameToken>'
        "<wsse:Username>labuser</wsse:Username>"
        f'<wsse:Password Type="#PasswordDigest">{digest}</wsse:Password>'
        f"<wsse:Nonce>{base64.b64encode(nonce).decode()}</wsse:Nonce>"
        f"<wsu:Created>{created}</wsu:Created>"
        "</wsse:UsernameToken></wsse:Security>"
    )


def _envelope(body: str) -> str:
    return (
        '<?xml version="1.0" encoding="utf-8"?><soap-env:Envelope '
        'xmlns:soap-env="http://www.w3.org/2003/05/soap-envelope">'
        f"<soap-env:Header>{_security()}</soap-env:Header>"
        f"<soap-env:Body>{body}</soap-env:Body></soap-env:Envelope>"
    )


def _camera() -> web.Application:
    async def device_service(request: web.Request) -> web.Response:
        text = await request.text()
        assert "<wsse:Nonce>" in text  # the camera saw the real header
        return web.Response(
            text="<Envelope><Body><Model>DS-2CD2787G3T-LIZSY</Model></Body></Envelope>",
            content_type="application/soap+xml",
        )

    async def imaging(request: web.Request) -> web.Response:
        text = await request.text()
        return web.Response(
            text=f"<Envelope><Body><Set ok='{'Brightness>40' in text}'/></Body></Envelope>",
            content_type="application/soap+xml",
        )

    app = web.Application()
    app.router.add_post("/onvif/device_service", device_service)
    app.router.add_post("/onvif/Imaging", imaging)
    return app


def _calls(base: str, brightness: int) -> tuple[str, str, str]:
    with requests.Session() as session:
        session.headers["Connection"] = "close"
        info = session.post(
            f"{base}/onvif/device_service",
            data=_envelope("<GetDeviceInformation/>").encode(),
            headers={"Content-Type": SOAP},
            timeout=5,
        )
        written = session.post(
            f"{base}/onvif/Imaging",
            data=_envelope(
                f"<SetImagingSettings><Brightness>{brightness}</Brightness></SetImagingSettings>"
            ),
            headers={"Content-Type": SOAP},
            timeout=5,
        )
        return info.text, written.text, info.headers.get("Content-Type", "")


@pytest.fixture
async def recorded(tmp_path, monkeypatch):
    monkeypatch.setenv("FREESDN_CASSETTE_DIR", str(tmp_path))
    monkeypatch.setenv("FREESDN_RECORD_FIXTURES", "1")
    for name in harness._LOGIN_ENVS:  # a recording shell's login is not this test's
        monkeypatch.delenv(name, raising=False)
    server = TestServer(_camera(), host="127.0.0.1")
    await server.start_server()
    try:
        with harness.use_cassette("lab/requests_onvif"):
            # requests blocks: off the loop the loopback server runs on
            live = await asyncio.to_thread(_calls, str(server.make_url("")).rstrip("/"), 40)
    finally:
        await server.close()
    monkeypatch.delenv("FREESDN_RECORD_FIXTURES")
    raw = (tmp_path / "lab" / "requests_onvif.json").read_text(encoding="utf-8")
    return live, raw


async def test_recording_requests_keeps_it_live_and_stores_no_ws_security(recorded):
    (info, written, content_type), raw = recorded
    assert "DS-2CD2787G3T-LIZSY" in info and "ok='True'" in written
    assert content_type.startswith("application/soap+xml")
    for kept_out in ("Security", "Nonce", "PasswordDigest", "labuser", "Created"):
        assert kept_out not in raw, kept_out
    calls = json.loads(raw)["interactions"]
    assert [c["request"]["path"] for c in calls] == ["/onvif/device_service", "/onvif/Imaging"]
    assert "<Brightness>40</Brightness>" in calls[1]["request"]["body"]["text"]
    assert "<soap-env:Header></soap-env:Header>" in calls[0]["request"]["body"]["text"]


async def test_requests_replay_without_the_camera_and_a_fresh_header(recorded):
    with harness.use_cassette("lab/requests_onvif"):
        info, written, content_type = await asyncio.to_thread(_calls, "http://192.0.2.30", 40)
    assert "DS-2CD2787G3T-LIZSY" in info and "ok='True'" in written
    assert content_type.startswith("application/soap+xml")


async def test_a_requests_replay_fails_when_the_write_changed(recorded):
    with harness.use_cassette("lab/requests_onvif"), pytest.raises(AssertionError) as err:
        await asyncio.to_thread(_calls, "http://192.0.2.30", 41)
    assert "request body differs" in str(err.value)


async def test_requests_is_restored_after_the_cassette(recorded):
    before = requests.Session.send
    with harness.use_cassette("lab/requests_onvif"):
        assert requests.Session.send is not before
    assert requests.Session.send is before


@pytest.mark.parametrize(
    "header",
    [
        "<wsse:Security a='1'><x>secret</x></wsse:Security>",
        "<Security><x>secret</x></Security >",
        "<o:Security o:mustUnderstand='1'/>",
    ],
)
def test_the_ws_security_header_goes_whatever_its_prefix(header: str) -> None:
    body = f"<Envelope><Header>{header}<To>x</To></Header><Body/></Envelope>".encode()
    assert harness._without_ws_security(body) == (
        b"<Envelope><Header><To>x</To></Header><Body/></Envelope>"
    )
