# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 FreeSDN
"""ONVIF PTZ moves and recording searches as they go out (E172).

Both built parts of the request with ``create_type("PTZSpeed")``, ``("SearchScope")`` and
so on: types of ONVIF's schema namespace, not of the PTZ or search service's, so zeep
raised LookupError before anything was sent. Every move answered "PTZ control failed" and
every search was empty. (GetStreamUri and the imaging write had the same fault.)

The requests are built by the installed onvif-zeep from its own WSDL files, and what would
go to the camera is read back from the wire. No device is contacted. The search service is
given to the adapter here; how it finds a device's own is in test_onvif_recording_services.
"""

from __future__ import annotations

import os
from types import SimpleNamespace
from typing import Any

import pytest
import requests
from lxml import etree

import app.core.runtime_flags as runtime_flags
from app.adapters.onvif.adapter import ONVIFAdapter

HOST = "192.0.2.30"
SOAP = "http://www.w3.org/2003/05/soap-envelope"
NS = {
    "s": SOAP,
    "tptz": "http://www.onvif.org/ver20/ptz/wsdl",
    "tse": "http://www.onvif.org/ver10/search/wsdl",
    "tt": "http://www.onvif.org/ver10/schema",
}
ANSWERS = {
    "ContinuousMove": '<ContinuousMoveResponse xmlns="http://www.onvif.org/ver20/ptz/wsdl"/>',
    "FindRecordings": '<FindRecordingsResponse xmlns="http://www.onvif.org/ver10/search/wsdl">'
    "<SearchToken>s-1</SearchToken></FindRecordingsResponse>",
    "GetRecordingSearchResults": "<GetRecordingSearchResultsResponse "
    'xmlns="http://www.onvif.org/ver10/search/wsdl" xmlns:tt="http://www.onvif.org/ver10/schema">'
    "<ResultList><tt:SearchState>Completed</tt:SearchState><tt:RecordingInformation>"
    "<tt:RecordingToken>rec-1</tt:RecordingToken><tt:Source><tt:SourceId>src</tt:SourceId>"
    "<tt:Name>n</tt:Name><tt:Location>l</tt:Location><tt:Description>d</tt:Description>"
    "<tt:Address>a</tt:Address></tt:Source><tt:Content>c</tt:Content>"
    "<tt:RecordingStatus>Recording</tt:RecordingStatus></tt:RecordingInformation></ResultList>"
    "</GetRecordingSearchResultsResponse>",
}


class _Camera(requests.adapters.BaseAdapter):
    """The camera's end of the wire: keeps each request's body element."""

    def __init__(self) -> None:
        super().__init__()
        self.asked: list[Any] = []

    def send(self, request: Any, **_: Any) -> requests.Response:
        envelope = etree.fromstring(request.body)
        operation = envelope.find("s:Body", NS)[0]
        self.asked.append(operation)
        body = ANSWERS[etree.QName(operation).localname]
        response = requests.Response()
        response.status_code = 200
        response.url, response.request = request.url, request
        response.headers["Content-Type"] = "application/soap+xml"
        response._content = (
            f'<s:Envelope xmlns:s="{SOAP}"><s:Body>{body}</s:Body></s:Envelope>'.encode()
        )
        return response

    def close(self) -> None:
        return None


@pytest.fixture
def camera(monkeypatch: pytest.MonkeyPatch) -> tuple[ONVIFAdapter, _Camera]:
    import onvif
    from onvif import ONVIFService

    monkeypatch.setattr(runtime_flags, "is_adapter_read_only", lambda: False)
    adapter = ONVIFAdapter(host=HOST, username="replay", password="replay", port=80)
    adapter._connected = True
    adapter._cam = SimpleNamespace()
    adapter._onvif_caps.has_ptz = adapter._onvif_caps.has_search = True
    monkeypatch.setattr(adapter, "_resolve_profile_token", lambda *_a, **_k: "Profile_1")
    wire = _Camera()
    wsdl = os.path.join(os.path.dirname(os.path.dirname(onvif.__file__)), "wsdl")
    for name, binding in (
        ("ptz", "{http://www.onvif.org/ver20/ptz/wsdl}PTZBinding"),
        ("search", "{http://www.onvif.org/ver10/search/wsdl}SearchBinding"),
    ):
        transport = adapter._soap_transport()
        transport.session.mount("http://", wire)
        service = ONVIFService(
            f"http://{HOST}/onvif/{name}",
            "replay",
            "replay",
            os.path.join(wsdl, f"{name}.wsdl"),
            transport=transport,
            binding_name=binding,
        )
        setattr(adapter, f"_{name}_service", service)
    return adapter, wire


@pytest.mark.parametrize(
    ("action", "pan_tilt", "zoom"),
    [
        ("left", (-0.5, 0.0), 0.0),
        ("up_right", (0.5, 0.5), 0.0),
        ("zoom_out", (0.0, 0.0), -0.5),
    ],
)
async def test_a_move_goes_out_with_its_direction_and_an_end(
    camera: tuple[ONVIFAdapter, _Camera],
    action: str,
    pan_tilt: tuple[float, float],
    zoom: float,
) -> None:
    """Fails on the old request: "PTZ control failed", and nothing on the wire."""
    adapter, wire = camera

    result = await adapter.ptz_control(action=action, speed=50, force=True)

    assert result.success, result.error
    (move,) = wire.asked
    assert move.findtext("tptz:ProfileToken", namespaces=NS) == "Profile_1"
    direction = move.find("tptz:Velocity/tt:PanTilt", NS)
    assert (float(direction.get("x")), float(direction.get("y"))) == pan_tilt
    assert float(move.find("tptz:Velocity/tt:Zoom", NS).get("x")) == zoom
    # The camera stops by itself after 5 s when no stop comes.
    assert move.findtext("tptz:Timeout", namespaces=NS) == "PT5S"


async def test_a_recording_search_goes_out_and_finds(
    camera: tuple[ONVIFAdapter, _Camera],
) -> None:
    """Fails on the old request: an empty list, and nothing on the wire."""
    adapter, wire = camera

    found = await adapter.search_recordings(max_results=20)

    assert [each["recording_token"] for each in found] == ["rec-1"]
    search, results = wire.asked
    assert search.find("tse:Scope", NS) is not None
    assert len(search.find("tse:Scope", NS)) == 0  # every recording
    assert search.findtext("tse:MaxMatches", namespaces=NS) == "20"
    assert search.findtext("tse:KeepAliveTime", namespaces=NS) == "PT1M"
    assert results.findtext("tse:SearchToken", namespaces=NS) == "s-1"
    assert results.findtext("tse:WaitTime", namespaces=NS) == "PT5S"
