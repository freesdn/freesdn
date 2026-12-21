# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A Hikvision camera's clock source: read it, point it at an NTP server, put it back.

Written for the 27.01 lab cameras (2026-12-09): the older one came up with its clock at
1970 and the owner asked for its NTP to be set through FreeSDN as a write test. FreeSDN
read a camera's time but had no way to set its NTP server.

The fake camera below answers like ISAPI: documents in Hikvision's default namespace,
and a refused write as HTTP 200 with a ``ResponseStatus`` whose ``statusCode`` is not 1.
No live device is contacted.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import httpx
import pytest
from pydantic import ValidationError

from app.adapters.exceptions import AdapterError, AdapterReadOnlyError
from app.adapters.hikvision.adapter import HikvisionAdapter, _find, _findtext, _parse_xml
from app.modules.cameras.schemas import CameraNtpRequest

NS = 'xmlns="http://www.hikvision.com/ver20/XMLSchema"'
TIME = (
    f'<?xml version="1.0" encoding="UTF-8"?>\n<Time version="2.0" {NS}>'
    "<timeMode>manual</timeMode><localTime>1970-01-01T08:12:44+08:00</localTime>"
    "<timeZone>CST-8:00:00</timeZone></Time>"
)
NTP = (
    f'<?xml version="1.0" encoding="UTF-8"?>\n<NTPServer version="2.0" {NS}>'
    "<id>1</id><addressingFormatType>hostname</addressingFormatType>"
    "<hostName>time.windows.com</hostName><ipAddress></ipAddress><portNo>123</portNo>"
    "<synchronizeInterval>1440</synchronizeInterval></NTPServer>"
)
OK = f'<ResponseStatus version="2.0" {NS}><statusCode>1</statusCode><statusString>OK</statusString></ResponseStatus>'
REFUSED = (
    f'<ResponseStatus version="2.0" {NS}><statusCode>6</statusCode>'
    "<statusString>Invalid Content</statusString><subStatusCode>badParameters</subStatusCode>"
    "</ResponseStatus>"
)
TIME_PATH, NTP_PATH = "/ISAPI/System/time", "/ISAPI/System/time/ntpServers/1"


class _Camera:
    def __init__(self) -> None:
        self.docs = {TIME_PATH: TIME, NTP_PATH: NTP}
        self.refuse: set[str] = set()
        self.puts: list[tuple[str, str]] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "GET":
            return httpx.Response(200, text=self.docs[path])
        body = request.content.decode()
        self.puts.append((path, body))
        if path in self.refuse:
            return httpx.Response(200, text=REFUSED)
        self.docs[path] = body
        return httpx.Response(200, text=OK)


def _adapter(camera: _Camera) -> HikvisionAdapter:
    adapter = HikvisionAdapter(host="10.250.20.21", username="admin", password="x", port=80)
    adapter._client = httpx.AsyncClient(transport=httpx.MockTransport(camera.handler))
    adapter._connected = True
    return adapter


def _doc(camera: _Camera, path: str) -> Any:
    root = _parse_xml(camera.docs[path])
    assert root is not None
    return root


async def test_the_clock_source_is_read_from_both_documents() -> None:
    got = await _adapter(_Camera()).get_ntp_settings()
    assert got == {
        "time_mode": "manual",
        "time_zone": "CST-8:00:00",
        "device_time": "1970-01-01T08:12:44+08:00",
        "server": "time.windows.com",
        "addressing": "hostname",
        "port": 123,
        "interval_minutes": 1440,
    }


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
async def test_pointing_the_clock_at_lab_edge_keeps_the_camera_s_documents() -> None:
    camera = _Camera()
    adapter = _adapter(camera)
    wanted = {"server": "10.250.20.1", "port": 123, "interval_minutes": 60, "time_mode": "NTP"}
    assert (await adapter.set_ntp_settings(wanted, force=True))["success"] is True

    ntp = _doc(camera, NTP_PATH)
    assert _findtext(ntp, "addressingFormatType") == "ipaddress"
    assert _findtext(ntp, "ipAddress") == "10.250.20.1"
    assert _findtext(ntp, "synchronizeInterval") == "60"
    assert _findtext(ntp, "id") == "1" and _findtext(ntp, "hostName") == "time.windows.com"
    assert _findtext(_doc(camera, TIME_PATH), "timeMode") == "NTP"
    assert _findtext(_doc(camera, TIME_PATH), "timeZone") == "CST-8:00:00"
    # Hikvision's parser refuses ElementTree's ns0: prefixes
    assert all("ns0:" not in body and NS in body for _, body in camera.puts)

    after = await adapter.get_ntp_settings()
    assert (after["time_mode"], after["server"], after["interval_minutes"]) == (
        "NTP",
        "10.250.20.1",
        60,
    )


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
async def test_an_older_camera_without_an_address_element_gets_it_in_schema_order() -> None:
    """The lab DS-2CD2183G0-I (V5.6.821 build 260330) sends NTPServer with no
    ``ipAddress`` at all; it belongs after ``hostName``, not after the interval."""
    camera = _Camera()
    camera.docs[NTP_PATH] = camera.docs[NTP_PATH].replace("<ipAddress></ipAddress>", "")
    await _adapter(camera).set_ntp_settings(
        {"server": "10.250.20.1", "time_mode": "NTP"}, force=True
    )
    names = [child.tag.rsplit("}", 1)[-1] for child in _doc(camera, NTP_PATH)]
    assert names == [
        "id",
        "addressingFormatType",
        "hostName",
        "ipAddress",
        "portNo",
        "synchronizeInterval",
    ]


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
async def test_the_captured_settings_put_the_camera_back() -> None:
    camera = _Camera()
    adapter = _adapter(camera)
    before = await adapter.get_ntp_settings()
    await adapter.set_ntp_settings({"server": "10.250.20.1", "time_mode": "NTP"}, force=True)
    await adapter.set_ntp_settings(before, force=True)  # the staged write's rollback
    restored = await adapter.get_ntp_settings()
    for key in ("time_mode", "server", "addressing", "port", "interval_minutes"):
        assert restored[key] == before[key], key


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
async def test_a_camera_that_had_no_server_gets_only_its_mode_back() -> None:
    camera = _Camera()
    camera.docs[NTP_PATH] = camera.docs[NTP_PATH].replace("time.windows.com", "")
    adapter = _adapter(camera)
    before = await adapter.get_ntp_settings()
    assert before["server"] == ""
    await adapter.set_ntp_settings({"server": "10.250.20.1", "time_mode": "NTP"}, force=True)
    camera.puts.clear()
    await adapter.set_ntp_settings(before, force=True)
    assert [path for path, _ in camera.puts] == [TIME_PATH]  # no empty server is sent
    assert _findtext(_doc(camera, TIME_PATH), "timeMode") == "manual"


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
@pytest.mark.parametrize("path", [NTP_PATH, TIME_PATH])
async def test_a_refusal_sent_with_http_200_fails_the_write(path: str) -> None:
    camera = _Camera()
    camera.refuse.add(path)
    with pytest.raises(AdapterError, match="badParameters"):
        await _adapter(camera).set_ntp_settings(
            {"server": "10.250.20.1", "time_mode": "NTP"}, force=True
        )


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: True)
async def test_read_only_mode_refuses_before_the_camera_is_touched() -> None:
    camera = _Camera()
    with pytest.raises(AdapterReadOnlyError):
        await _adapter(camera).set_ntp_settings({"server": "10.250.20.1"}, force=True)
    assert camera.puts == []


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
@pytest.mark.parametrize(
    ("server", "addressing", "tag"),
    [
        ("10.250.20.1", "ipaddress", "ipAddress"),
        ("2001:db8::1", "ipaddress", "ipv6Address"),
        ("ntp.lab.invalid", "hostname", "hostName"),
    ],
)
async def test_each_address_form_lands_in_its_own_element(
    server: str, addressing: str, tag: str
) -> None:
    camera = _Camera()
    await _adapter(camera).set_ntp_settings({"server": server, "time_mode": "NTP"}, force=True)
    ntp = _doc(camera, NTP_PATH)
    assert _findtext(ntp, "addressingFormatType") == addressing
    assert _find(ntp, tag) is not None and _findtext(ntp, tag) == server


@patch("app.adapters.hikvision.adapter._is_adapter_read_only", lambda: False)
@pytest.mark.parametrize("server", ["10.250.20.1</ipAddress><x>", "a b", "-bad.example"])
async def test_a_server_that_is_not_an_address_or_host_never_reaches_the_camera(
    server: str,
) -> None:
    camera = _Camera()
    with pytest.raises(ValueError):
        await _adapter(camera).set_ntp_settings({"server": server}, force=True)
    assert camera.puts == []


@pytest.mark.parametrize("server", ["10.250.20.1; reboot", "<x>", "", "a" * 254])
def test_the_api_refuses_a_server_that_is_not_an_address_or_host(server: str) -> None:
    with pytest.raises(ValidationError):
        CameraNtpRequest(server=server)


def test_the_api_takes_an_address_or_host_and_bounds_the_rest() -> None:
    assert CameraNtpRequest(server=" 10.250.20.1 ").server == "10.250.20.1"
    assert CameraNtpRequest(server="ntp.lab.invalid").interval_minutes == 60
    with pytest.raises(ValidationError):
        CameraNtpRequest(server="10.250.20.1", interval_minutes=0)
    with pytest.raises(ValidationError):
        CameraNtpRequest(server="10.250.20.1", port=70000)
