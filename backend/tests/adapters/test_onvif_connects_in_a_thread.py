# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""A device that does not answer holds up its own test, and no other request (E830).

onvif-zeep is synchronous, and its client asks the device as it is made. The adapter made it
in the event loop: the test of a recorder at an address where nothing answers stopped every
other request until the call timed out.

The library is the installed one, with its own WSDL files, and so is the adapter; what the
device answers is given on the wire. No device is contacted.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest
import requests
from lxml import etree

from app.adapters.exceptions import AdapterConnectionError
from app.adapters.hikvision.adapter import HikvisionAdapter
from app.modules.cameras.service import NVRDiscoveryService

SOAP = "http://www.w3.org/2003/05/soap-envelope"
CAPABILITIES = (
    '<GetCapabilitiesResponse xmlns="http://www.onvif.org/ver10/device/wsdl" '
    'xmlns:tt="http://www.onvif.org/ver10/schema"><Capabilities><tt:Media>'
    "<tt:XAddr>http://10.77.0.5/onvif/media</tt:XAddr><tt:StreamingCapabilities/>"
    "</tt:Media></Capabilities></GetCapabilitiesResponse>"
)
#: How long the device keeps a call waiting, and how long another request may wait for it.
HANGS, WAITS = 5.0, 2.0


@pytest.mark.parametrize("answered", [0, 1], ids=["as it is made", "at its second question"])
async def test_a_silent_recorder_holds_up_nobody_else(
    monkeypatch: pytest.MonkeyPatch, answered: int
) -> None:
    """Fails on the old adapter: nothing else ran for the 5 seconds. Without a vendor, as the
    page sends it: Hikvision's own API first, then ONVIF."""
    asked: list[str] = []

    async def no_hikvision(_self: Any) -> bool:
        raise AdapterConnectionError("nothing answers", adapter_id="hikvision")

    def send(_self: Any, request: Any, **_: Any) -> requests.Response:
        operation = etree.fromstring(request.body).find(f"{{{SOAP}}}Body")[0]
        asked.append(etree.QName(operation).localname)
        if len(asked) > answered:
            time.sleep(HANGS)
            raise requests.ConnectTimeout("nothing answers")
        response = requests.Response()
        response.status_code = 200
        response.url, response.request = request.url, request
        response.headers["Content-Type"] = "application/soap+xml"
        response._content = (
            f'<s:Envelope xmlns:s="{SOAP}"><s:Body>{CAPABILITIES}</s:Body></s:Envelope>'
        ).encode()
        return response

    monkeypatch.setattr(HikvisionAdapter, "connect", no_hikvision)
    monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", send)
    test = asyncio.create_task(
        NVRDiscoveryService(None).test_connection("10.77.0.5", 80, "ops", "typed-secret")
    )
    longest, ran = 0.0, time.monotonic()
    while not test.done():
        await asyncio.sleep(0.02)
        longest, ran = max(longest, time.monotonic() - ran), time.monotonic()

    assert longest < WAITS, f"every other request waited {longest:.1f} s"
    assert asked == ["GetCapabilities"] * (answered + 1)
    said = await test
    assert said["success"] is False and "Cannot reach device" in said["error"], said
